package python

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jfrog/build-info-go/utils/pythonutils"
	"github.com/jfrog/gofrog/datastructures"
	rtUtils "github.com/jfrog/jfrog-cli-core/v2/artifactory/utils"
	coreCommonTests "github.com/jfrog/jfrog-cli-core/v2/common/tests"
	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-security/sca/bom/buildinfo/technologies"
	"github.com/jfrog/jfrog-client-go/utils/log"
	"github.com/stretchr/testify/require"
	"golang.org/x/exp/maps"
	"golang.org/x/exp/slices"

	"github.com/jfrog/jfrog-client-go/xray/services/utils"

	"github.com/jfrog/jfrog-cli-core/v2/utils/tests"
	securityutils "github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-cli-security/utils/techutils"
	"github.com/stretchr/testify/assert"
)

func TestBuildPipDependencyListSetuppy(t *testing.T) {
	// Create and change directory to test workspace
	_, cleanUp := technologies.CreateTestWorkspace(t, filepath.Join("projects", "package-managers", "python", "pip", "pip", "setuppyproject"))
	defer cleanUp()
	// Run getModulesDependencyTrees
	rootNode, uniqueDeps, _, err := BuildDependencyTree(technologies.BuildInfoBomGeneratorParams{}, techutils.Pip)
	assert.NoError(t, err)
	assert.Contains(t, uniqueDeps, PythonPackageTypeIdentifier+"pexpect:4.8.0")
	assert.Contains(t, uniqueDeps, PythonPackageTypeIdentifier+"ptyprocess:0.7.0")
	assert.Contains(t, uniqueDeps, PythonPackageTypeIdentifier+"pip-example:1.2.3")
	assert.Len(t, rootNode, 1)
	// Test direct dependency
	tests.GetAndAssertNode(t, rootNode, "pip-example:1.2.3")
	if len(rootNode) > 0 {
		assert.NotEmpty(t, rootNode[0].Nodes)
		if rootNode[0].Nodes != nil {
			// Test child module
			childNode := tests.GetAndAssertNode(t, rootNode[0].Nodes, "pexpect:4.8.0")
			// Test sub child module
			tests.GetAndAssertNode(t, childNode.Nodes, "ptyprocess:0.7.0")
		}
	}
}

func TestPipDependencyListCustomInstallArgs(t *testing.T) {
	// Create and change directory to test workspace
	mainPath := filepath.Join("projects", "package-managers", "python", "pip", "pip")
	actualMainPath, cleanUp := technologies.CreateTestWorkspace(t, mainPath)
	defer cleanUp()
	assert.NoError(t, os.Chdir(filepath.Join(actualMainPath, "referenceproject")))
	// Run getModulesDependencyTrees
	params := technologies.BuildInfoBomGeneratorParams{InstallCommandArgs: []string{"--force-reinstall"}}
	rootNode, uniqueDeps, _, err := BuildDependencyTree(params, techutils.Pip)
	validatePipRequirementsProject(t, err, uniqueDeps, rootNode)
}

func TestBuildPipDependencyListSetuppyForCuration(t *testing.T) {
	// Curation removes the old pip cache in the JFrog home; keep the developer's own home untouched.
	t.Setenv("JFROG_CLI_HOME_DIR", t.TempDir())
	// Create and change directory to test workspace
	_, cleanUp := technologies.CreateTestWorkspace(t, filepath.Join("projects", "package-managers", "python", "pip", "pip", "setuppyproject"))
	defer cleanUp()
	// Run getModulesDependencyTrees
	params := technologies.BuildInfoBomGeneratorParams{IsCurationCmd: true}
	rootNode, uniqueDeps, downloadUrls, err := BuildDependencyTree(params, techutils.Pip)
	assert.NoError(t, err)
	assert.Contains(t, uniqueDeps, PythonPackageTypeIdentifier+"pexpect:4.8.0")
	assert.Contains(t, uniqueDeps, PythonPackageTypeIdentifier+"ptyprocess:0.7.0")
	assert.Contains(t, uniqueDeps, PythonPackageTypeIdentifier+"pip-example:1.2.3")
	assert.Len(t, rootNode, 1)
	tests.GetAndAssertNode(t, rootNode, "pip-example:1.2.3")
	if assert.NotNil(t, rootNode[0].Nodes) && assert.NotEmpty(t, rootNode[0].Nodes) {
		// Test child module
		childNode := tests.GetAndAssertNode(t, rootNode[0].Nodes, "pexpect:4.8.0")
		// Test sub child module
		tests.GetAndAssertNode(t, childNode.Nodes, "ptyprocess:0.7.0")

		assert.NotEmpty(t, downloadUrls)
		url, exist := downloadUrls[PythonPackageTypeIdentifier+"ptyprocess:0.7.0"]
		assert.True(t, exist)
		assert.True(t, strings.HasSuffix(url, "packages/22/a6/858897256d0deac81a172289110f31629fc4cee19b6f01283303e18c8db3/ptyprocess-0.7.0-py2.py3-none-any.whl"))

		url, exist = downloadUrls[PythonPackageTypeIdentifier+"pexpect:4.8.0"]
		assert.True(t, exist)
		assert.True(t, strings.HasSuffix(url, "packages/39/7b/88dbb785881c28a102619d46423cb853b46dbccc70d3ac362d99773a78ce/pexpect-4.8.0-py2.py3-none-any.whl"))
	}
}

func TestPipDependencyListRequirementsFallback(t *testing.T) {
	// Create and change directory to test workspace
	_, cleanUp := technologies.CreateTestWorkspace(t, filepath.Join("projects", "package-managers", "python", "pip", "pip", "requirementsproject"))
	defer cleanUp()
	// No requirements file field specified, expect the command to use the fallback 'pip install -r requirements.txt' command
	rootNode, uniqueDeps, _, err := BuildDependencyTree(technologies.BuildInfoBomGeneratorParams{}, techutils.Pip)
	validatePipRequirementsProject(t, err, uniqueDeps, rootNode)
}

func validatePipRequirementsProject(t *testing.T, err error, uniqueDeps []string, rootNode []*utils.GraphNode) {
	assert.NoError(t, err)
	assert.Contains(t, uniqueDeps, PythonPackageTypeIdentifier+"pexpect:4.7.0")
	assert.Contains(t, uniqueDeps, PythonPackageTypeIdentifier+"ptyprocess:0.7.0")
	require.Len(t, rootNode, 1)
	if assert.GreaterOrEqual(t, len(rootNode[0].Nodes), 2) {
		childNode := tests.GetAndAssertNode(t, rootNode[0].Nodes, "pexpect:4.7.0")
		if childNode != nil {
			// Test child module
			tests.GetAndAssertNode(t, childNode.Nodes, "ptyprocess:0.7.0")
		}
	}
}

func TestBuildPipDependencyListRequirements(t *testing.T) {
	// Create and change directory to test workspace
	_, cleanUp := technologies.CreateTestWorkspace(t, filepath.Join("projects", "package-managers", "python", "pip", "pip", "requirementsproject"))
	defer cleanUp()
	// Run getModulesDependencyTrees
	rootNode, uniqueDeps, _, err := BuildDependencyTree(technologies.BuildInfoBomGeneratorParams{PipRequirementsFile: "requirements.txt"}, techutils.Pip)
	assert.NoError(t, err)
	assert.Contains(t, uniqueDeps, PythonPackageTypeIdentifier+"pexpect:4.7.0")
	assert.Contains(t, uniqueDeps, PythonPackageTypeIdentifier+"ptyprocess:0.7.0")
	assert.Len(t, rootNode, 1)
	if len(rootNode) > 0 {
		assert.NotEmpty(t, rootNode[0].Nodes)
		if rootNode[0].Nodes != nil {
			// Test root module
			directDepNode := tests.GetAndAssertNode(t, rootNode[0].Nodes, "pexpect:4.7.0")
			// Test child module
			tests.GetAndAssertNode(t, directDepNode.Nodes, "ptyprocess:0.7.0")
		}
	}
}

func TestBuildPipenvDependencyList(t *testing.T) {
	// Create and change directory to test workspace
	_, cleanUp := technologies.CreateTestWorkspace(t, filepath.Join("projects", "package-managers", "python", "pipenv", "pipenv", "pipenvproject"))
	defer cleanUp()
	expectedPipenvUniqueDeps := []string{
		PythonPackageTypeIdentifier + "toml:0.10.2",
		PythonPackageTypeIdentifier + "pexpect:4.8.0",
		PythonPackageTypeIdentifier + "ptyprocess:0.7.0",
	}
	// Run getModulesDependencyTrees
	rootNode, uniqueDeps, _, err := BuildDependencyTree(technologies.BuildInfoBomGeneratorParams{}, techutils.Pipenv)
	if err != nil {
		t.Fatal(err)
	}
	assert.ElementsMatch(t, uniqueDeps, expectedPipenvUniqueDeps, "First is actual, Second is Expected")
	assert.Len(t, rootNode, 1)
	if len(rootNode) > 0 {
		assert.NotEmpty(t, rootNode[0].Nodes)
		// Test child module
		childNode := tests.GetAndAssertNode(t, rootNode[0].Nodes, "pexpect:4.8.0")
		// Test sub child module
		if assert.NotNil(t, childNode) {
			tests.GetAndAssertNode(t, childNode.Nodes, "ptyprocess:0.7.0")
		}
	}
}

func TestShouldRunPythonInstallForPipenv(t *testing.T) {
	assert.False(t, shouldRunPythonInstall(technologies.BuildInfoBomGeneratorParams{SkipAutoInstall: true}, techutils.Pipenv))
	assert.True(t, shouldRunPythonInstall(technologies.BuildInfoBomGeneratorParams{
		SkipAutoInstall: true,
		IsCurationCmd:   true,
	}, techutils.Pipenv))
	assert.True(t, shouldRunPythonInstall(technologies.BuildInfoBomGeneratorParams{}, techutils.Pipenv))
}

func TestBuildPoetryDependencyList(t *testing.T) {
	// Create and change directory to test workspace
	_, cleanUp := technologies.CreateTestWorkspace(t, filepath.Join("projects", "package-managers", "python", "poetry", "my-poetry-project"))
	defer cleanUp()
	expectedPoetryUniqueDeps := []string{
		PythonPackageTypeIdentifier + "wcwidth:0.2.13",
		PythonPackageTypeIdentifier + "colorama:0.4.6",
		PythonPackageTypeIdentifier + "packaging:24.2",
		PythonPackageTypeIdentifier + "python:",
		PythonPackageTypeIdentifier + "pluggy:0.13.1",
		PythonPackageTypeIdentifier + "py:1.11.0",
		PythonPackageTypeIdentifier + "atomicwrites:1.4.1",
		PythonPackageTypeIdentifier + "attrs:25.1.0",
		PythonPackageTypeIdentifier + "more-itertools:10.6.0",
		PythonPackageTypeIdentifier + "numpy:1.26.4",
		PythonPackageTypeIdentifier + "pytest:5.4.3",
	}
	// Run getModulesDependencyTrees. SkipAutoInstall avoids running `poetry install`
	// (which would fail on CI if locked packages lack wheels for the current Python version),
	// relying instead on build-info-go's direct poetry.lock parsing.
	rootNode, uniqueDeps, _, err := BuildDependencyTree(technologies.BuildInfoBomGeneratorParams{SkipAutoInstall: true}, techutils.Poetry)
	if err != nil {
		t.Fatal(err)
	}
	assert.ElementsMatch(t, uniqueDeps, expectedPoetryUniqueDeps, "First is actual, Second is Expected")
	assert.Len(t, rootNode, 1)
	if len(rootNode) > 0 {
		assert.NotEmpty(t, rootNode[0].Nodes)
		// Test child module
		childNode := tests.GetAndAssertNode(t, rootNode[0].Nodes, "pytest:5.4.3")
		// Test sub child module
		if assert.NotNil(t, childNode) {
			tests.GetAndAssertNode(t, childNode.Nodes, "packaging:24.2")
		}
	}
}

func TestBuildDependencyTreeWhenInstallForbidden(t *testing.T) {
	// This feature is currently supported and tested for Pip and Poetry only
	testcases := []struct {
		name                             string
		testDir                          string
		technology                       techutils.Technology
		installBeforeFetchingInitialDeps bool
		rootDetected                     bool
	}{
		// pip
		{
			name:                             "pip: project not installed | install forbidden",
			testDir:                          filepath.Join("projects", "package-managers", "python", "pip", "pip", "requirementsproject"),
			technology:                       techutils.Pip,
			installBeforeFetchingInitialDeps: false,
			rootDetected:                     false,
		},
		{
			name:                             "pip: project installed before dep tree construction| install forbidden",
			testDir:                          filepath.Join("projects", "package-managers", "python", "pip", "pip", "requirementsproject"),
			technology:                       techutils.Pip,
			installBeforeFetchingInitialDeps: true,
			rootDetected:                     false,
		},
		{
			name:                             "poetry: project not installed | install forbidden",
			testDir:                          filepath.Join("projects", "package-managers", "python", "poetry", "poetry"),
			technology:                       techutils.Poetry,
			installBeforeFetchingInitialDeps: false,
			rootDetected:                     false,
		},
		{
			// Poetry's BuildDependencyTree reads poetry.lock directly, so a pre-existing
			// lock file is the equivalent of "already installed" without requiring `poetry
			// install` (which would need network access to resolve/download packages).
			name:                             "poetry: lock file pre-exists | install forbidden",
			testDir:                          filepath.Join("projects", "package-managers", "python", "poetry", "poetry-preinstalled"),
			technology:                       techutils.Poetry,
			installBeforeFetchingInitialDeps: false,
			rootDetected:                     false,
		},
	}

	for _, test := range testcases {
		t.Run(test.name, func(t *testing.T) {
			testDir, cleanUp := technologies.CreateTestWorkspace(t, test.testDir)
			defer cleanUp()

			// Create virtual env according to package manager if needed
			if !test.installBeforeFetchingInitialDeps {
				// If we install before calling BuildDependencyTree a virtual environment is going to be created, and we don't have to do it manually
				if test.technology == techutils.Pip {
					restoreEnv, err := SetPipVirtualEnvPath()
					defer func() {
						assert.NoError(t, restoreEnv(), "restoring env after setting pip virtual env creation failed")
					}()
					require.NoError(t, err)
				}
			}

			// Setting scan params
			params := technologies.BuildInfoBomGeneratorParams{SkipAutoInstall: true}
			if test.technology == techutils.Pip {
				params.PipRequirementsFile = "requirements.txt"
			}

			if test.installBeforeFetchingInitialDeps {
				rootDetected, restoreEnv, err := runPythonInstall(params, pythonutils.PythonTool(test.technology))
				defer func() {
					assert.NoError(t, restoreEnv(), "restoring env after setting "+test.technology+" virtual env creation failed")
				}()
				require.NoError(t, err)
				assert.Equal(t, test.rootDetected, rootDetected, "Root detection mismatch for "+test.technology+" technology")
			}

			// Checking dependencies before BuildDependencyTree
			localDependenciesPath, err := config.GetJfrogDependenciesPath()
			assert.NoError(t, err)
			// We use the dependencies graph and not the list of dependencies since the list includes only direct dependencies
			dependenciesGraphBeforeBuildDepTree, _, err := pythonutils.GetPythonDependencies(pythonutils.PythonTool(test.technology), testDir, localDependenciesPath, log.GetLogger())
			assert.NoError(t, err)

			var dependenciesBeforeBuildDepTree []string
			switch test.technology {
			case techutils.Pip:
				dependenciesBeforeBuildDepTree = maps.Keys(dependenciesGraphBeforeBuildDepTree)
			case techutils.Poetry:
				if len(dependenciesGraphBeforeBuildDepTree) != 0 {
					// getPoetryDependencies only adds a package as a graph key when it has
					// at least one dependency; the root package (the project itself) is
					// always added.  For a simple single-dependency project (packaging, no
					// transitives) the graph has exactly one key, so maps.Keys(...)[0] is
					// deterministic and its VALUE is the list of direct dependencies – the
					// same set BuildDependencyTree traverses into uniqueDeps.
					mapKey := maps.Keys(dependenciesGraphBeforeBuildDepTree)[0]
					dependenciesBeforeBuildDepTree = dependenciesGraphBeforeBuildDepTree[mapKey]
				}
			}

			// Build dependency tree
			_, uniqueDeps, _, err := BuildDependencyTree(params, test.technology)
			require.NoError(t, err)
			var trimmedUniqueDeps []string
			for _, dep := range uniqueDeps {
				trimmedUniqueDeps = append(trimmedUniqueDeps, strings.TrimPrefix(dep, "pypi://"))
			}
			slices.Sort(dependenciesBeforeBuildDepTree)
			slices.Sort(trimmedUniqueDeps)
			assert.Equal(t, dependenciesBeforeBuildDepTree, trimmedUniqueDeps)
		})
	}
}

func TestValidateMinimumPipVersion(t *testing.T) {
	for _, supportedVersion := range []string{"22.2", "22.2.0", "22.3.1", "23.0.1", "26.3.1"} {
		assert.NoError(t, validateMinimumPipVersion(supportedVersion), supportedVersion)
	}
	assert.NoError(t, validateMinimumPipVersion(""))
	for _, oldVersion := range []string{"21.3.1", "22.0.4", "22.1.2"} {
		err := validateMinimumPipVersion(oldVersion)
		assert.EqualError(t, err, "JFrog CLI pip curation requires pip 22.2.0 or higher. The current version is: "+oldVersion)
	}
}

func TestGetPipInstallArgs(t *testing.T) {
	assert.Equal(t, []string{"-m", "pip", "install", "."}, getPipInstallArgs("", "", ""))
	assert.Equal(t, []string{"-m", "pip", "install", "-r", "requirements.txt"}, getPipInstallArgs("requirements.txt", "", ""))

	assert.Equal(t, []string{"-m", "pip", "install", ".", "-i", "https://user@pass:remote.url/repo"}, getPipInstallArgs("", "https://user@pass:remote.url/repo", ""))
	assert.Equal(t, []string{"-m", "pip", "install", "-r", "requirements.txt", "-i", "https://user@pass:remote.url/repo"}, getPipInstallArgs("requirements.txt", "https://user@pass:remote.url/repo", ""))
	assert.Equal(t, []string{"-m", "pip", "install", ".", "--ignore-installed", "--report", "report.json", "--dry-run", "--no-cache-dir"}, getPipInstallArgs("", "", "report.json"))
	assert.Equal(t,
		[]string{"-m", "pip", "install", "-r", "requirements.txt", "-i", "https://remote.url/repo", "--ignore-installed", "--report", "report.json", "--dry-run", "--no-cache-dir", "--pre"},
		getPipInstallArgs("requirements.txt", "https://remote.url/repo", "report.json", "--dry-run", "--no-cache-dir", "--cache-dir", "/my/cache", "--pre"))
	assert.Equal(t, []string{"-m", "pip", "install", ".", "--cache-dir", "/my/cache"}, getPipInstallArgs("", "", "", "--cache-dir", "/my/cache"))
}

// =============================================================================
// Unit tests for Poetry curation helpers.
// These tests do not require poetry, pip, or a real Artifactory — they exercise
// the pure helpers and the filesystem-only branches added for `jf ca --poetry`.
// =============================================================================

func TestNormalizePypiName(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"Flask", "flask"},
		{"PyYAML", "pyyaml"},
		{"zope.interface", "zope-interface"},
		{"jaraco_classes", "jaraco-classes"},
		{"foo___bar.baz", "foo-bar-baz"},
		{"foo--bar", "foo-bar"},
		{"already-normalized", "already-normalized"},
		{"", ""},
	}
	for _, c := range cases {
		t.Run(c.in, func(t *testing.T) {
			assert.Equal(t, c.want, NormalizePypiName(c.in))
		})
	}
}

func TestParsePoetryScalar(t *testing.T) {
	cases := []struct {
		name    string
		line    string
		key     string
		wantVal string
		wantOk  bool
	}{
		{"basic key value", `name = "flask"`, "name", "flask", true},
		{"extra whitespace around equals", `name   =    "flask"`, "name", "flask", true},
		{"empty quoted value is ok", `name = ""`, "name", "", true},
		{"wrong key returns false", `version = "1.0"`, "name", "", false},
		{"unquoted value returns false", `name = flask`, "name", "", false},
		{"single quotes not supported", `name = 'flask'`, "name", "", false},
		{"missing closing quote returns false", `name = "flask`, "name", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotVal, gotOk := parsePoetryScalar(c.line, c.key)
			assert.Equal(t, c.wantOk, gotOk, "ok mismatch")
			assert.Equal(t, c.wantVal, gotVal, "value mismatch")
		})
	}
}

func TestPickPoetryHrefByFilename(t *testing.T) {
	body := []byte(`<html><body>
<a href="packages/aa/bb/Flask-2.0.0.tar.gz#sha256=abc">Flask-2.0.0.tar.gz</a>
<a href="packages/cc/dd/Flask-2.0.0-py3-none-any.whl#sha256=def">Flask-2.0.0-py3-none-any.whl</a>
</body></html>`)

	t.Run("returns href without fragment when filename matches", func(t *testing.T) {
		got := pickPoetryHrefByFilename(body, []string{"Flask-2.0.0-py3-none-any.whl"})
		assert.Equal(t, "packages/cc/dd/Flask-2.0.0-py3-none-any.whl", got)
	})

	t.Run("returns empty when no filename matches", func(t *testing.T) {
		got := pickPoetryHrefByFilename(body, []string{"unrelated.whl"})
		assert.Equal(t, "", got)
	})

	t.Run("returns empty for empty body", func(t *testing.T) {
		got := pickPoetryHrefByFilename(nil, []string{"Flask-2.0.0.tar.gz"})
		assert.Equal(t, "", got)
	})

	t.Run("matches first href when multiple wanted files are present", func(t *testing.T) {
		got := pickPoetryHrefByFilename(body, []string{
			"Flask-2.0.0.tar.gz",
			"Flask-2.0.0-py3-none-any.whl",
		})
		// Both match; pickPoetryHrefByFilename returns the first hit in body order.
		assert.Equal(t, "packages/aa/bb/Flask-2.0.0.tar.gz", got)
	})
}

func TestParsePoetryLockPackages(t *testing.T) {
	t.Run("v2 inline files format", func(t *testing.T) {
		fixture := []byte(`# generated by poetry
[[package]]
name = "flask"
version = "2.0.0"
description = "Web framework"
files = [
    {file = "Flask-2.0.0.tar.gz", hash = "sha256:abc"},
    {file = "Flask-2.0.0-py3-none-any.whl", hash = "sha256:def"},
]

[[package]]
name = "click"
version = "8.0.1"
files = [
    {file = "click-8.0.1-py3-none-any.whl", hash = "sha256:ghi"},
]

[metadata]
lock-version = "2.0"
`)
		got := parsePoetryLockPackages(fixture)
		require.Len(t, got, 2)

		assert.Equal(t, "flask", got[0].Name)
		assert.Equal(t, "2.0.0", got[0].Version)
		assert.ElementsMatch(t, []string{
			"Flask-2.0.0.tar.gz",
			"Flask-2.0.0-py3-none-any.whl",
		}, got[0].Files)

		assert.Equal(t, "click", got[1].Name)
		assert.Equal(t, "8.0.1", got[1].Version)
		assert.ElementsMatch(t, []string{"click-8.0.1-py3-none-any.whl"}, got[1].Files)
	})

	t.Run("v1 metadata.files format", func(t *testing.T) {
		fixture := []byte(`[[package]]
name = "flask"
version = "2.0.0"

[[package]]
name = "click"
version = "8.0.1"

[metadata]
lock-version = "1.1"

[metadata.files]
flask = [
    {file = "Flask-2.0.0.tar.gz", hash = "sha256:abc"},
]
click = [
    {file = "click-8.0.1-py3-none-any.whl", hash = "sha256:ghi"},
]
`)
		got := parsePoetryLockPackages(fixture)
		require.Len(t, got, 2)
		assert.Equal(t, "flask", got[0].Name)
		assert.ElementsMatch(t, []string{"Flask-2.0.0.tar.gz"}, got[0].Files)
		assert.Equal(t, "click", got[1].Name)
		assert.ElementsMatch(t, []string{"click-8.0.1-py3-none-any.whl"}, got[1].Files)
	})

	t.Run("v1 quoted dotted key in metadata.files", func(t *testing.T) {
		fixture := []byte(`[[package]]
name = "zope.interface"
version = "5.0.0"

[metadata]
lock-version = "1.1"

[metadata.files]
"zope.interface" = [
    {file = "zope.interface-5.0.0.tar.gz", hash = "sha256:aaa"},
    {file = "zope.interface-5.0.0-cp39-cp39-linux_x86_64.whl", hash = "sha256:bbb"},
]
`)
		got := parsePoetryLockPackages(fixture)
		require.Len(t, got, 1)
		assert.Equal(t, "zope.interface", got[0].Name)
		assert.ElementsMatch(t, []string{
			"zope.interface-5.0.0.tar.gz",
			"zope.interface-5.0.0-cp39-cp39-linux_x86_64.whl",
		}, got[0].Files,
			"files for a dotted package with a quoted key in [metadata.files] must be collected")
	})

	t.Run("v1 file value containing '= [' is not mistaken for a package key", func(t *testing.T) {
		// A file entry whose name contains "= [" appears mid-array, before the
		// real wheel. A bare strings.Contains(line, "= [") guard would treat it as
		// a new package key, reset currentMetaPkg, and silently drop flask's files.
		fixture := []byte(`[[package]]
name = "flask"
version = "2.0.0"

[metadata]
lock-version = "1.1"

[metadata.files]
flask = [
    {file = "weird = [name].whl", hash = "sha256:abc"},
    {file = "Flask-2.0.0.tar.gz", hash = "sha256:def"},
]
`)
		got := parsePoetryLockPackages(fixture)
		require.Len(t, got, 1)
		assert.Equal(t, "flask", got[0].Name)
		assert.ElementsMatch(t, []string{
			"weird = [name].whl",
			"Flask-2.0.0.tar.gz",
		}, got[0].Files,
			"files must stay attributed to flask, not to a spurious metadata key")
	})

	t.Run("empty content returns empty slice", func(t *testing.T) {
		got := parsePoetryLockPackages(nil)
		assert.Empty(t, got)
	})

	t.Run("comments only returns empty slice", func(t *testing.T) {
		got := parsePoetryLockPackages([]byte("# only a comment\n# another\n"))
		assert.Empty(t, got)
	})
}

func TestBuildPoetryDownloadUrlsMapInputValidation(t *testing.T) {
	t.Run("nil server details returns error", func(t *testing.T) {
		_, err := buildPoetryDownloadUrlsMap(nil, "poetry-repo")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "server details")
	})

	t.Run("empty artifactory url returns error", func(t *testing.T) {
		_, err := buildPoetryDownloadUrlsMap(&config.ServerDetails{}, "poetry-repo")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "server details")
	})

	t.Run("empty repository returns error", func(t *testing.T) {
		sd := &config.ServerDetails{ArtifactoryUrl: "http://example.com/artifactory/"}
		_, err := buildPoetryDownloadUrlsMap(sd, "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "repository must be configured")
	})
}

func TestReadPoetryLockIfExists(t *testing.T) {
	t.Run("returns error when poetry.lock is missing", func(t *testing.T) {
		t.Chdir(t.TempDir())
		_, err := readPoetryLockIfExists()
		require.Error(t, err)
		assert.Contains(t, err.Error(), poetryLockFile)
	})

	t.Run("parses lock content when present", func(t *testing.T) {
		dir := t.TempDir()
		lockContent := []byte(`[[package]]
name = "flask"
version = "2.0.0"
files = [
    {file = "Flask-2.0.0.tar.gz", hash = "sha256:abc"},
]

[metadata]
lock-version = "2.0"
`)
		require.NoError(t, os.WriteFile(filepath.Join(dir, poetryLockFile), lockContent, 0600))
		t.Chdir(dir)

		got, err := readPoetryLockIfExists()
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, "flask", got[0].Name)
		assert.Equal(t, "2.0.0", got[0].Version)
		assert.ElementsMatch(t, []string{"Flask-2.0.0.tar.gz"}, got[0].Files)
	})
}

// TestSetCurationSourceInPyproject covers the three source-handling cases:
//
//  1. pyproject.toml has no [[tool.poetry.source]] → a single entry named
//     after the Artifactory repo (`repoName`) is added.
//  2. pyproject.toml has exactly one [[tool.poetry.source]] with a name
//     that differs from the Artifactory repo → the user's name is
//     preserved and only the URL is rewritten. This is the regression
//     guard for the bug where renaming the source forced Poetry to abort
//     the relock with "Repository '<old-name>' does not exist" and push
//     every `jf ca` run with a pre-existing lock into the no-lockfile
//     probe path.
//  3. pyproject.toml has multiple [[tool.poetry.source]] entries → every
//     name is preserved and every URL is rewritten to the curation
//     pass-through.
func TestSetCurationSourceInPyproject(t *testing.T) {
	const (
		repoName = "my-curation-repo"
		repoURL  = "https://example.com/artifactory/api/curation/audit/my-curation-repo"
	)

	t.Run("no existing source — falls back to repoName", func(t *testing.T) {
		dir := t.TempDir()
		initial := []byte(`[tool.poetry]
name = "test-project"
version = "0.1.0"
description = "fixture"
`)
		pyprojectPath := filepath.Join(dir, pyprojectToml)
		require.NoError(t, os.WriteFile(pyprojectPath, initial, 0600))
		t.Chdir(dir)

		require.NoError(t, setCurationSourceInPyproject(repoName, repoURL, 0))

		written, err := os.ReadFile(pyprojectPath)
		require.NoError(t, err)
		out := string(written)
		assert.Contains(t, out, repoName, "fallback name must be written when pyproject has no existing source")
		assert.Contains(t, out, repoURL)
		assert.True(t, strings.Contains(out, "tool.poetry.source") || strings.Contains(out, "[tool.poetry]"),
			"expected pyproject.toml to retain a tool.poetry section, got:\n%s", out)
	})

	t.Run("existing single source with different name — name preserved, url rewritten", func(t *testing.T) {
		dir := t.TempDir()
		initial := []byte(`[tool.poetry]
name = "test-project"
version = "0.1.0"

[[tool.poetry.source]]
name = "poetry-test"
url = "https://example.com/artifactory/api/pypi/my-curation-repo/simple"
`)
		pyprojectPath := filepath.Join(dir, pyprojectToml)
		require.NoError(t, os.WriteFile(pyprojectPath, initial, 0600))
		t.Chdir(dir)

		require.NoError(t, setCurationSourceInPyproject(repoName, repoURL, 0))

		written, err := os.ReadFile(pyprojectPath)
		require.NoError(t, err)
		out := string(written)

		assert.Contains(t, out, `name = "poetry-test"`,
			"user's source name must be preserved so poetry.lock stays in sync; got:\n%s", out)
		assert.Contains(t, out, repoURL, "URL must be rewritten to the curation pass-through")
		assert.NotContains(t, out, `name = "`+repoName+`"`,
			"the Artifactory repo name must NOT replace the user's source name when one already exists; got:\n%s", out)
	})

	t.Run("existing multi-source — all names preserved, all urls rewritten", func(t *testing.T) {
		dir := t.TempDir()
		initial := []byte(`[tool.poetry]
name = "test-project"
version = "0.1.0"

[[tool.poetry.source]]
name = "primary-mirror"
url = "https://example.com/artifactory/api/pypi/my-curation-repo/simple"

[[tool.poetry.source]]
name = "secondary-mirror"
url = "https://example.com/artifactory/api/pypi/other-repo/simple"
`)
		pyprojectPath := filepath.Join(dir, pyprojectToml)
		require.NoError(t, os.WriteFile(pyprojectPath, initial, 0600))
		t.Chdir(dir)

		require.NoError(t, setCurationSourceInPyproject(repoName, repoURL, 0))

		written, err := os.ReadFile(pyprojectPath)
		require.NoError(t, err)
		out := string(written)

		assert.Contains(t, out, `name = "primary-mirror"`, "first source name must be preserved; got:\n%s", out)
		assert.Contains(t, out, `name = "secondary-mirror"`, "second source name must be preserved; got:\n%s", out)
		assert.Contains(t, out, repoURL, "URLs must be rewritten to the curation pass-through")
		assert.NotContains(t, out, "/api/pypi/my-curation-repo/simple",
			"original non-curation URL on first source must be replaced")
		assert.NotContains(t, out, "/api/pypi/other-repo/simple",
			"original non-curation URL on second source must be replaced")
	})

	t.Run("dotted dependency name is not corrupted", func(t *testing.T) {
		dir := t.TempDir()
		initial := []byte(`[tool.poetry]
name = "test-project"
version = "0.1.0"

[tool.poetry.dependencies]
python = "^3.11"
"zope.interface" = "5.0.0"
`)
		pyprojectPath := filepath.Join(dir, pyprojectToml)
		require.NoError(t, os.WriteFile(pyprojectPath, initial, 0600))
		t.Chdir(dir)

		require.NoError(t, setCurationSourceInPyproject(repoName, repoURL, 1))

		written, err := os.ReadFile(pyprojectPath)
		require.NoError(t, err)
		out := string(written)

		assert.Contains(t, out, `"zope.interface" = "5.0.0"`,
			"quoted dotted dependency key must survive the pyproject.toml rewrite; got:\n%s", out)
		assert.Contains(t, out, repoURL)
	})
}

func TestExtractPoetrySourceNames(t *testing.T) {
	t.Run("nil returns nil", func(t *testing.T) {
		assert.Nil(t, extractPoetrySourceNames(nil))
	})
	t.Run("wrong type returns nil", func(t *testing.T) {
		assert.Nil(t, extractPoetrySourceNames("not-an-array"))
		assert.Nil(t, extractPoetrySourceNames(map[string]any{"name": "x"}))
	})
	t.Run("entries without name are skipped", func(t *testing.T) {
		got := extractPoetrySourceNames([]any{
			map[string]any{"url": "https://x"},
			map[string]any{"name": "named", "url": "https://y"},
			map[string]any{"name": "   ", "url": "https://z"},
		})
		assert.Equal(t, []string{"named"}, got)
	})
	t.Run("duplicate names are deduped, order preserved", func(t *testing.T) {
		got := extractPoetrySourceNames([]any{
			map[string]any{"name": "a", "url": "https://1"},
			map[string]any{"name": "b", "url": "https://2"},
			map[string]any{"name": "a", "url": "https://3"},
		})
		assert.Equal(t, []string{"a", "b"}, got)
	})
}

func TestStripPoetrySourceBlocks(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{
			name: "no source blocks — content unchanged",
			in:   "[tool.poetry]\nname = \"x\"\n",
			want: "[tool.poetry]\nname = \"x\"\n",
		},
		{
			name: "single source block stripped, following section kept",
			in:   "[tool.poetry]\nname = \"x\"\n[[tool.poetry.source]]\nname = \"pypi\"\nurl = \"https://pypi.org\"\n[tool.poetry.dependencies]\npython = \"^3.9\"\n",
			want: "[tool.poetry]\nname = \"x\"\n[tool.poetry.dependencies]\npython = \"^3.9\"\n",
		},
		{
			name: "two consecutive source blocks stripped without consuming next section",
			in:   "[tool.poetry]\nname = \"x\"\n[[tool.poetry.source]]\nname = \"a\"\nurl = \"https://a\"\n[[tool.poetry.source]]\nname = \"b\"\nurl = \"https://b\"\n[tool.poetry.dependencies]\npython = \"^3.9\"\n",
			want: "[tool.poetry]\nname = \"x\"\n[tool.poetry.dependencies]\npython = \"^3.9\"\n",
		},
		{
			// The source block extends to EOF, so the trailing empty line
			// produced by the final newline is consumed along with it.
			name: "source block at EOF",
			in:   "[tool.poetry]\nname = \"x\"\n[[tool.poetry.source]]\nname = \"pypi\"\n",
			want: "[tool.poetry]\nname = \"x\"",
		},
		{
			name: "indented source header is still stripped",
			in:   "[tool.poetry]\n  [[tool.poetry.source]]\n  name = \"pypi\"\n[tool.poetry.dependencies]\n",
			want: "[tool.poetry]\n[tool.poetry.dependencies]\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, stripPoetrySourceBlocks(tc.in))
		})
	}
}

// TestBuildPoetryDownloadUrl_HTTP exercises the simple-index lookup that
// resolves a poetry.lock package to an absolute Artifactory download URL.
// The function:
//   - GETs /api/pypi/{repo}/simple/{normalized-name}/
//   - scans the body for an <a href> whose basename matches one of pkg.Files
//   - returns the href resolved against the simple-index URL
//
// The three cases below cover the happy path, the upstream-error path, and
// the listing-without-match path.
func TestBuildPoetryDownloadUrl_HTTP(t *testing.T) {
	const repo = "pypi-curation"
	pkg := poetryLockPackage{
		Name:    "telnyx",
		Version: "4.87.1",
		Files:   []string{"telnyx-4.87.1.tar.gz", "telnyx-4.87.1-py3-none-any.whl"},
	}

	t.Run("200 with matching filename returns absolute URL", func(t *testing.T) {
		server, _, rtManager := coreCommonTests.CreateRtRestsMockServer(t, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/simple/telnyx/") {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html><body>
<a href="../../packages/aa/bb/telnyx-4.87.1.tar.gz#sha256=abc">telnyx-4.87.1.tar.gz</a>
</body></html>`))
				return
			}
			t.Fatalf("unexpected request to %s", r.URL.Path)
		})
		defer server.Close()
		httpDetails := rtManager.GetConfig().GetServiceDetails().CreateHttpClientDetails()

		got, err := buildPoetryDownloadUrl(rtManager, &httpDetails, server.URL, repo, pkg)
		require.NoError(t, err)
		assert.Contains(t, got, "/packages/aa/bb/telnyx-4.87.1.tar.gz", "resolved URL must include the matched file path")
		assert.True(t, strings.HasPrefix(got, server.URL), "resolved URL must be absolute against the simple-index base, got %q", got)
		assert.NotContains(t, got, "#", "fragment must be stripped from the returned URL")
	})

	t.Run("non-200 from simple-index surfaces status code", func(t *testing.T) {
		server, _, rtManager := coreCommonTests.CreateRtRestsMockServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		})
		defer server.Close()
		httpDetails := rtManager.GetConfig().GetServiceDetails().CreateHttpClientDetails()

		_, err := buildPoetryDownloadUrl(rtManager, &httpDetails, server.URL, repo, pkg)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "404")
		assert.Contains(t, err.Error(), "simple-index")
	})

	t.Run("200 with no matching filename returns error", func(t *testing.T) {
		server, _, rtManager := coreCommonTests.CreateRtRestsMockServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body>
<a href="../../packages/aa/bb/telnyx-1.0.0.tar.gz">telnyx-1.0.0.tar.gz</a>
</body></html>`))
		})
		defer server.Close()
		httpDetails := rtManager.GetConfig().GetServiceDetails().CreateHttpClientDetails()

		_, err := buildPoetryDownloadUrl(rtManager, &httpDetails, server.URL, repo, pkg)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no matching href")
	})

	t.Run("uses normalized name in simple-index URL", func(t *testing.T) {
		// PEP 503: the URL segment must be the normalized name. A package
		// declared as "Flask_Babel" in poetry.lock must hit /simple/flask-babel/.
		var seenPath string
		server, _, rtManager := coreCommonTests.CreateRtRestsMockServer(t, func(w http.ResponseWriter, r *http.Request) {
			seenPath = r.URL.Path
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<a href="../../packages/aa/Flask_Babel-1.0.tar.gz">Flask_Babel-1.0.tar.gz</a>`))
		})
		defer server.Close()
		httpDetails := rtManager.GetConfig().GetServiceDetails().CreateHttpClientDetails()

		quirky := poetryLockPackage{Name: "Flask_Babel", Version: "1.0", Files: []string{"Flask_Babel-1.0.tar.gz"}}
		_, err := buildPoetryDownloadUrl(rtManager, &httpDetails, server.URL, repo, quirky)
		require.NoError(t, err)
		assert.Contains(t, seenPath, "/simple/flask-babel/", "must use PEP 503 normalized name in the simple-index URL, got %q", seenPath)
	})
}

func TestParsePoetryVersion(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"Poetry (version 1.8.3)", "1.8.3"},
		{"Poetry version 1.5.0", "1.5.0"},
		{"Poetry (version 2.0.0)", "2.0.0"},
		{"Poetry version 1.2.0", "1.2.0"},
		{"", ""},
		{"some unrelated output", ""},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			assert.Equal(t, tt.want, parsePoetryVersion(tt.in))
		})
	}
}

// writeFakeExecutable creates a platform-appropriate fake executable named
// executableName in dir and prepends dir to PATH so the fake shadows any real
// installation. On Unix it writes a shell script; on Windows a batch script.
func writeFakeExecutable(t *testing.T, dir, executableName, shContent, batContent string) {
	t.Helper()
	name := filepath.Join(dir, executableName)
	content := shContent
	if runtime.GOOS == "windows" {
		name += ".bat"
		content = batContent
	}
	require.NoError(t, os.WriteFile(name, []byte(content), 0755))
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	technologies.EnsureWindowsExeShim(t, dir, executableName)
}

func TestValidateMinimumPoetryVersionUnparsableMajorErrors(t *testing.T) {
	fakeDir := t.TempDir()
	writeFakeExecutable(t, fakeDir, "poetry",
		"#!/bin/sh\necho 'Poetry (version 2x.0.0)'\n",
		"@echo off\necho Poetry (version 2x.0.0)\n",
	)

	major, err := validateMinimumPoetryVersion(CurationPoetryMinimumVersion)
	require.Error(t, err, "unparsable major version must return an error, not (0, nil)")
	assert.Equal(t, 0, major)
}

func TestInstallPoetryDepsLockCheckErrorSurfacedOnRelockFailure(t *testing.T) {
	fakeDir := t.TempDir()
	writeFakeExecutable(t, fakeDir, "poetry",
		`#!/bin/sh
case "$*" in
  *"--version"*) echo "Poetry (version 1.8.0)"; exit 0 ;;
  *"check"*"--lock"*) echo "Error: SyntaxError in pyproject.toml at line 12" >&2; exit 1 ;;
  *"lock"*) echo "Error: cannot resolve dependencies" >&2; exit 1 ;;
  *) echo "unexpected call: $*" >&2; exit 2 ;;
esac
`,
		// Dispatches on %1 (the first argument) to avoid echo %* | findstr, which
		// breaks if any argument contains a cmd.exe metacharacter (|, >, &, <).
		`@echo off
if "%1"=="--version" goto :ver
if "%1"=="check" goto :chk
if "%1"=="lock" goto :lck
echo unexpected call: %* 1>&2
exit /b 2
:ver
echo Poetry (version 1.8.0)
exit /b 0
:chk
echo Error: SyntaxError in pyproject.toml at line 12 1>&2
exit /b 1
:lck
echo Error: cannot resolve dependencies 1>&2
exit /b 1
`,
	)

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, poetryLockFile), []byte("# lock\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, pyprojectToml), []byte("[tool.poetry]\nname=\"x\"\n"), 0600))
	t.Chdir(dir)

	_, restoreEnv, err := installPoetryDeps(technologies.BuildInfoBomGeneratorParams{
		IsCurationCmd: true,
	})
	if restoreEnv != nil {
		t.Cleanup(func() { _ = restoreEnv() })
	}
	require.Error(t, err)
	assert.Contains(t, err.Error(), "SyntaxError",
		"original check error must appear in the returned error chain")
}

func TestInstallPoetryDepsNonCurationErrorPropagated(t *testing.T) {
	fakeDir := t.TempDir()
	writeFakeExecutable(t, fakeDir, "poetry",
		"#!/bin/sh\necho 'install failed' >&2\nexit 1\n",
		"@echo off\necho install failed 1>&2\nexit /b 1\n",
	)

	_, _, err := installPoetryDeps(technologies.BuildInfoBomGeneratorParams{
		IsCurationCmd:          false,
		DependenciesRepository: "",
	})

	require.Error(t, err, "non-curation poetry install failure must propagate to the caller")
}

func TestWrapPoetryCurationErrReturnsCvsBlockedError(t *testing.T) {
	// CVS-stripped version: poetry emits "X (version) which doesn't match any versions".
	lockErr := errors.New("Because sample-project depends on telnyx (4.87.1) which doesn't match any versions, version solving failed.")
	wrapped := wrapPoetryCurationErr(lockErr)

	var cvsErr *CvsBlockedError
	require.ErrorAs(t, wrapped, &cvsErr, "CVS-filtered poetry error must be wrapped as *CvsBlockedError")
	require.Len(t, cvsErr.Packages, 1)
	assert.Equal(t, "telnyx", cvsErr.Packages[0].Name)
	assert.Equal(t, "4.87.1", cvsErr.Packages[0].Version)
	assert.ErrorIs(t, cvsErr, lockErr, "CvsBlockedError must unwrap to the original lock error")
}

func TestWrapPoetryCurationErrNonCvsPassesThrough(t *testing.T) {
	// A plain poetry install error (not CVS) must not be wrapped as CvsBlockedError.
	lockErr := errors.New("SolverProblemError: incompatible package constraint")
	wrapped := wrapPoetryCurationErr(lockErr)

	var cvsErr *CvsBlockedError
	assert.False(t, errors.As(wrapped, &cvsErr), "non-CVS poetry error must not be wrapped as *CvsBlockedError")
	assert.ErrorIs(t, wrapped, lockErr)
}

func TestWrapPoetryCurationErrMsgToUserPath(t *testing.T) {
	// Poetry emits an HTTP 403 during poetry lock (real download block, not CVS
	// index stripping). IsForbiddenOutput recognises "http error 403" for poetry,
	// so GetMsgToUserForCurationBlock returns a non-empty user-facing message.
	// wrapPoetryCurationErr must join the original error with that message.
	lockErr := errors.New("http error 403 downloading https://artifactory.example.com/telnyx-4.87.1.tar.gz")
	wrapped := wrapPoetryCurationErr(lockErr)

	var cvsErr *CvsBlockedError
	assert.False(t, errors.As(wrapped, &cvsErr), "403-blocked poetry error must not be wrapped as *CvsBlockedError")
	assert.ErrorIs(t, wrapped, lockErr, "original lockErr must be in the error chain")
	assert.Contains(t, wrapped.Error(), "poetry", "user-facing message must mention the package manager")
}

func TestParsePipenvVersion(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"pipenv, version 2023.7.4", "2023.7.4"},
		{"pipenv, version 2026.6.1", "2026.6.1"},
		{"pipenv, version 2022.1.8", "2022.1.8"},
		// Extra whitespace / prefix lines must still match
		{"some preamble\npipenv, version 2024.11.26\n", "2024.11.26"},
		// Non-matching strings
		{"", ""},
		{"some unrelated output", ""},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			assert.Equal(t, tt.want, parsePipenvVersion(tt.in))
		})
	}
}

func TestValidateMinimumPipenvVersionOk(t *testing.T) {
	fakeDir := t.TempDir()
	writeFakeExecutable(t, fakeDir, "pipenv",
		"#!/bin/sh\necho 'pipenv, version 2025.0.0'\n",
		"@echo off\necho pipenv, version 2025.0.0\n",
	)
	require.NoError(t, validateMinimumPipenvVersion())
}

func TestValidateMinimumPipenvVersionTooOld(t *testing.T) {
	fakeDir := t.TempDir()
	writeFakeExecutable(t, fakeDir, "pipenv",
		"#!/bin/sh\necho 'pipenv, version 2022.1.1'\n",
		"@echo off\necho pipenv, version 2022.1.1\n",
	)
	err := validateMinimumPipenvVersion()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "2023.7.4", "error must mention the minimum required version")
	assert.Contains(t, err.Error(), "2022.1.1", "error must mention the installed version")
}

func TestValidateMinimumPipenvVersionUnparsable(t *testing.T) {
	fakeDir := t.TempDir()
	writeFakeExecutable(t, fakeDir, "pipenv",
		"#!/bin/sh\necho 'unrecognized output'\n",
		"@echo off\necho unrecognized output\n",
	)
	err := validateMinimumPipenvVersion()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "parse")
}

func TestInstallPipenvDepsCurationNoRepoNoNativeErrors(t *testing.T) {
	// When IsCurationCmd=true, no DependenciesRepository, and no Pipfile with an
	// Artifactory [[source]], installPipenvDeps must return an actionable error.
	dir := t.TempDir()
	t.Chdir(dir)
	pipConfigPath := filepath.Join(dir, "pip.conf")
	require.NoError(t, os.WriteFile(pipConfigPath, nil, 0600))
	t.Setenv("PIP_CONFIG_FILE", pipConfigPath)
	require.NoError(t, os.WriteFile(pipfileFile, []byte(`[[source]]
name = "pypi"
url = "https://pypi.org/simple"

[packages]
requests = "*"
`), 0600))
	params := technologies.BuildInfoBomGeneratorParams{
		IsCurationCmd:          true,
		DependenciesRepository: "",
	}
	_, restore, err := installPipenvDeps(params)
	require.NotNil(t, restore)
	t.Cleanup(func() { require.NoError(t, restore()) })
	require.Error(t, err)
	assert.Contains(t, err.Error(), "pip.conf")
	assert.Contains(t, err.Error(), "Pipfile")
}

func TestInstallPipenvDepsCurationNativeFromPipfile(t *testing.T) {
	// When IsCurationCmd=true and no DependenciesRepository but Pipfile has an
	// Artifactory [[source]], installPipenvDeps must detect the repo natively
	// and call runPipenvInstallFromRemoteRegistry (which will fail here because
	// pipenv isn't installed in the test env — but it must NOT error with the
	// "pipenv-config" message; it must get past native detection).
	fakeDir := t.TempDir()
	t.Cleanup(func() { makeTreeWritable(fakeDir) })
	testURL := "https://myuser:mytoken@myartifactory.jfrog.io/artifactory/api/pypi/my-pip-repo/simple" // #nosec G101 -- test fixture, not a real credential
	pipfileContent := fmt.Sprintf(`[[source]]
url = "%s"
verify_ssl = true
name = "artifactory"

[packages]
requests = "==2.31.0"
`, testURL)
	require.NoError(t, os.WriteFile(filepath.Join(fakeDir, "Pipfile"), []byte(pipfileContent), 0644))
	t.Chdir(fakeDir)

	params := technologies.BuildInfoBomGeneratorParams{
		IsCurationCmd:          true,
		DependenciesRepository: "",
	}
	_, restore, err := installPipenvDeps(params)
	require.NotNil(t, restore)
	t.Cleanup(func() { require.NoError(t, restore()) })
	// The call will fail because pipenv/virtualenv is not available in the test
	// environment, but it must NOT fail with a "pipenv-config/Pipfile" config error.
	if err != nil {
		assert.NotContains(t, err.Error(), "pipenv-config", "native detection must succeed; error must come from pipenv CLI, not config")
		assert.NotContains(t, err.Error(), "Artifactory [[source]]", "native detection must succeed; error must come from pipenv CLI, not config")
	}
}

func TestParsePipfileArtifactorySource(t *testing.T) {
	tests := []struct {
		name       string
		content    string
		wantRepo   string
		wantArtURL string
		wantUser   string
		wantPass   string
	}{
		{
			name:       "standard Artifactory pypi source with credentials",
			content:    "[[source]]\nurl = \"https://myuser:mytoken@myartifactory.jfrog.io/artifactory/api/pypi/my-pip-repo/simple\"\nverify_ssl = true\nname = \"artifactory\"", // #nosec G101 -- test fixture, not a real credential
			wantRepo:   "my-pip-repo",
			wantArtURL: "https://myartifactory.jfrog.io/artifactory/",
			wantUser:   "myuser",
			wantPass:   "mytoken",
		},
		{
			name:       "package index selects Artifactory source",
			content:    "[[source]]\nurl = \"https://acme.jfrog.io/artifactory/api/pypi/curation-repo/simple\"\nname = \"primary\"\n\n[[source]]\nurl = \"https://admin:s3cret@acme.jfrog.io/artifactory/api/pypi/curation-repo/simple\"\nname = \"jfrog\"\n\n[packages]\nrequests = {version = \"*\", index = \"jfrog\"}", // #nosec G101 -- test fixture, not a real credential
			wantRepo:   "curation-repo",
			wantArtURL: "https://acme.jfrog.io/artifactory/",
			wantUser:   "admin",
			wantPass:   "s3cret",
		},
		{
			name: "no Artifactory source — returns empty",
			content: `[[source]]
url = "https://pypi.org/simple"
name = "pypi"`,
			wantRepo: "",
		},
		{
			name:     "empty Pipfile",
			content:  "",
			wantRepo: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			pipfilePath := filepath.Join(dir, "Pipfile")
			require.NoError(t, os.WriteFile(pipfilePath, []byte(tt.content), 0644))

			sd, repo, err := ParsePipfileArtifactorySource(pipfilePath)
			require.NoError(t, err)
			assert.Equal(t, tt.wantRepo, repo)
			if tt.wantRepo == "" {
				assert.Nil(t, sd)
				return
			}
			require.NotNil(t, sd)
			assert.Equal(t, tt.wantArtURL, sd.ArtifactoryUrl)
			assert.Equal(t, tt.wantUser, sd.User)
			assert.Equal(t, tt.wantPass, sd.Password)
		})
	}
}

func TestEffectivePipfileSourceNames(t *testing.T) {
	t.Run("Sources[0] is effective for an index-less package", func(t *testing.T) {
		cfg := pipfileConfig{
			Sources: []pipfileSource{
				{Name: "jfrog", URL: "https://acme.jfrog.io/artifactory/api/pypi/repo/simple"},
				{Name: "other", URL: "https://packages.example.com/simple"},
			},
			Packages: map[string]any{"requests": "*"},
		}
		names, err := effectivePipfileSourceNames(cfg)
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{"jfrog"}, names)
	})

	t.Run("Sources[0] is not effective when every package has an explicit index", func(t *testing.T) {
		cfg := pipfileConfig{
			Sources: []pipfileSource{
				{Name: "other", URL: "https://packages.example.com/simple"},
				{Name: "jfrog", URL: "https://acme.jfrog.io/artifactory/api/pypi/repo/simple"},
			},
			Packages: map[string]any{
				"requests": map[string]any{"version": "*", "index": "jfrog"},
			},
		}
		names, err := effectivePipfileSourceNames(cfg)
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{"jfrog"}, names)
	})

	t.Run("no sources and no index assignment is valid", func(t *testing.T) {
		cfg := pipfileConfig{Packages: map[string]any{"requests": "*"}}
		names, err := effectivePipfileSourceNames(cfg)
		require.NoError(t, err)
		assert.Empty(t, names)
	})

	t.Run("no sources but an index assignment errors", func(t *testing.T) {
		cfg := pipfileConfig{
			Packages: map[string]any{"requests": map[string]any{"version": "*", "index": "jfrog"}},
		}
		_, err := effectivePipfileSourceNames(cfg)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no [[source]] entries")
	})

	t.Run("no packages falls back to Sources[0]", func(t *testing.T) {
		cfg := pipfileConfig{
			Sources: []pipfileSource{
				{Name: "jfrog", URL: "https://acme.jfrog.io/artifactory/api/pypi/repo/simple"},
				{Name: "other", URL: "https://packages.example.com/simple"},
			},
		}
		names, err := effectivePipfileSourceNames(cfg)
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{"jfrog"}, names)
	})
}

func TestMergePipenvCredentials(t *testing.T) {
	target := &config.ServerDetails{ArtifactoryUrl: "https://acme.jfrog.io/artifactory/"}
	endpoint, err := endpointFromServer(target, "repo")
	require.NoError(t, err)

	t.Run("no credentials anywhere is not an error", func(t *testing.T) {
		merged, err := mergePipenvCredentials(target, endpoint, nil, nil)
		require.NoError(t, err)
		assert.Empty(t, merged.User)
		assert.Empty(t, merged.Password)
		assert.Empty(t, merged.AccessToken)
	})

	t.Run("complete source credentials are selected", func(t *testing.T) {
		source := &config.ServerDetails{User: "u", Password: "p"}
		merged, err := mergePipenvCredentials(target, endpoint, []*config.ServerDetails{source}, nil)
		require.NoError(t, err)
		assert.Equal(t, "u", merged.User)
		assert.Equal(t, "p", merged.Password)
	})

	t.Run("access token wins over password on the selected source", func(t *testing.T) {
		source := &config.ServerDetails{User: "u", Password: "p", AccessToken: "tok"}
		merged, err := mergePipenvCredentials(target, endpoint, []*config.ServerDetails{source}, nil)
		require.NoError(t, err)
		assert.Equal(t, "tok", merged.AccessToken)
		assert.Empty(t, merged.Password)
	})

	t.Run("partial source credentials error", func(t *testing.T) {
		source := &config.ServerDetails{User: "u"}
		_, err := mergePipenvCredentials(target, endpoint, []*config.ServerDetails{source}, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "selected Pipfile source has incomplete credentials")
	})

	t.Run("conflicting complete source credentials error", func(t *testing.T) {
		sourceA := &config.ServerDetails{User: "a", Password: "p"}
		sourceB := &config.ServerDetails{User: "b", Password: "p"}
		_, err := mergePipenvCredentials(target, endpoint, []*config.ServerDetails{sourceA, sourceB}, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "conflicting credentials")
	})

	t.Run("agreeing complete source credentials do not conflict", func(t *testing.T) {
		sourceA := &config.ServerDetails{User: "u", Password: "p"}
		sourceB := &config.ServerDetails{User: "u", Password: "p"}
		merged, err := mergePipenvCredentials(target, endpoint, []*config.ServerDetails{sourceA, sourceB}, nil)
		require.NoError(t, err)
		assert.Equal(t, "u", merged.User)
	})

	t.Run("configured resolver credentials are used when no source has any", func(t *testing.T) {
		withCreds := &config.ServerDetails{ArtifactoryUrl: target.ArtifactoryUrl, User: "u", Password: "p"}
		merged, err := mergePipenvCredentials(withCreds, endpoint, nil, nil)
		require.NoError(t, err)
		assert.Equal(t, "u", merged.User)
	})

	t.Run("configured resolver partial credentials error", func(t *testing.T) {
		withCreds := &config.ServerDetails{ArtifactoryUrl: target.ArtifactoryUrl, User: "u"}
		_, err := mergePipenvCredentials(withCreds, endpoint, nil, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "configured resolver has incomplete credentials")
	})

	t.Run("matching fallback credentials are used as a last resort", func(t *testing.T) {
		fallback := &config.ServerDetails{ArtifactoryUrl: target.ArtifactoryUrl, User: "u", Password: "p"}
		merged, err := mergePipenvCredentials(target, endpoint, nil, fallback)
		require.NoError(t, err)
		assert.Equal(t, "u", merged.User)
		assert.Equal(t, target.ArtifactoryUrl, merged.ArtifactoryUrl)
	})

	t.Run("matching fallback partial credentials error", func(t *testing.T) {
		fallback := &config.ServerDetails{ArtifactoryUrl: target.ArtifactoryUrl, User: "u"}
		_, err := mergePipenvCredentials(target, endpoint, nil, fallback)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "matching JFrog server has incomplete credentials")
	})

	t.Run("non-matching fallback is ignored even with credentials", func(t *testing.T) {
		fallback := &config.ServerDetails{ArtifactoryUrl: "https://other.jfrog.io/artifactory/", User: "u", Password: "p"}
		merged, err := mergePipenvCredentials(target, endpoint, nil, fallback)
		require.NoError(t, err)
		assert.Empty(t, merged.User)
	})
}

func TestParsePipfileArtifactorySourceNotFound(t *testing.T) {
	_, _, err := ParsePipfileArtifactorySource("/nonexistent/path/Pipfile")
	require.Error(t, err)
}

func TestResolvePipfileArtifactorySource(t *testing.T) {
	writePipfile := func(t *testing.T, content string) string {
		path := filepath.Join(t.TempDir(), "Pipfile")
		require.NoError(t, os.WriteFile(path, []byte(content), 0600))
		return path
	}
	target := &config.ServerDetails{
		ArtifactoryUrl: "https://acme.jfrog.io/artifactory/",
		XrayUrl:        "https://acme.jfrog.io/xray/",
		User:           "configured-user",
		Password:       "configured-token", // #nosec G101 -- test fixture
	}

	t.Run("source aliases for the same endpoint are allowed", func(t *testing.T) {
		path := writePipfile(t, `[[source]]
name = "jfrog"
url = "https://acme.jfrog.io/artifactory/api/pypi/repo/simple"

[[source]]
name = "alias"
url = "https://acme.jfrog.io/artifactory/api/pypi/repo/simple"

[packages]
requests = "*"
`)
		server, repo, err := ResolvePipfileArtifactorySource(path, target, "repo", nil)
		require.NoError(t, err)
		assert.Equal(t, "repo", repo)
		assert.Equal(t, "configured-token", server.Password)
	})

	t.Run("unused secondary endpoint does not affect resolution", func(t *testing.T) {
		path := writePipfile(t, `[[source]]
name = "jfrog"
url = "https://acme.jfrog.io/artifactory/api/pypi/repo/simple"

[[source]]
name = "other"
url = "https://bad-user-only@packages.example.com/simple"

[packages]
requests = "*"
`)
		server, repo, err := ResolvePipfileArtifactorySource(path, target, "repo", nil)
		require.NoError(t, err)
		assert.Equal(t, "repo", repo)
		assert.Equal(t, "configured-token", server.Password)
	})

	t.Run("unused non-Artifactory Sources[0] does not affect resolution", func(t *testing.T) {
		path := writePipfile(t, `[[source]]
name = "other"
url = "https://bad-user-only@packages.example.com/simple"

[[source]]
name = "jfrog"
url = "https://acme.jfrog.io/artifactory/api/pypi/repo/simple"

[packages]
requests = {version = "*", index = "jfrog"}
`)
		server, repo, err := ResolvePipfileArtifactorySource(path, target, "repo", nil)
		require.NoError(t, err)
		assert.Equal(t, "repo", repo)
		assert.Equal(t, "configured-token", server.Password)
	})

	t.Run("unused Artifactory source is not selected natively", func(t *testing.T) {
		path := writePipfile(t, `[[source]]
name = "pypi"
url = "https://pypi.org/simple"

[[source]]
name = "jfrog"
url = "https://acme.jfrog.io/artifactory/api/pypi/repo/simple"

[packages]
requests = "*"
`)
		server, repo, err := ResolvePipfileArtifactorySource(path, nil, "", nil)
		require.NoError(t, err)
		assert.Nil(t, server)
		assert.Empty(t, repo)
	})

	t.Run("assigned secondary endpoint is rejected", func(t *testing.T) {
		path := writePipfile(t, `[[source]]
name = "jfrog"
url = "https://acme.jfrog.io/artifactory/api/pypi/repo/simple"

[[source]]
name = "other"
url = "https://packages.example.com/simple"

[packages]
requests = {version = "*", index = "other"}
`)
		_, _, err := ResolvePipfileArtifactorySource(path, target, "repo", nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `source "other"`)
	})

	t.Run("search all sources rejects another endpoint", func(t *testing.T) {
		path := writePipfile(t, `[[source]]
name = "jfrog"
url = "https://acme.jfrog.io/artifactory/api/pypi/repo/simple"

[[source]]
name = "other"
url = "https://packages.example.com/simple"

[packages]
requests = "*"

[pipenv]
install_search_all_sources = true
`)
		_, _, err := ResolvePipfileArtifactorySource(path, target, "repo", nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `source "other"`)
	})

	t.Run("duplicate source names are rejected", func(t *testing.T) {
		path := writePipfile(t, `[[source]]
name = "jfrog"
url = "https://acme.jfrog.io/artifactory/api/pypi/repo/simple"

[[source]]
name = "jfrog"
url = "https://acme.jfrog.io/artifactory/api/pypi/other/simple"
`)
		_, _, err := ResolvePipfileArtifactorySource(path, target, "repo", nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "duplicate source name")
	})

	t.Run("complete source credentials win", func(t *testing.T) {
		path := writePipfile(t, `[[source]]
name = "jfrog"
url = "https://source-user:source-token@acme.jfrog.io/artifactory/api/pypi/repo/simple"
`)
		server, _, err := ResolvePipfileArtifactorySource(path, target, "repo", nil)
		require.NoError(t, err)
		assert.Equal(t, "source-user", server.User)
		assert.Equal(t, "source-token", server.Password)
	})

	t.Run("matching fallback supplies credentials", func(t *testing.T) {
		path := writePipfile(t, `[[source]]
name = "jfrog"
url = "https://acme.jfrog.io/artifactory/api/pypi/repo/simple"
`)
		credentialless := &config.ServerDetails{ArtifactoryUrl: target.ArtifactoryUrl}
		server, _, err := ResolvePipfileArtifactorySource(path, credentialless, "repo", target)
		require.NoError(t, err)
		assert.Equal(t, "configured-user", server.User)
		assert.Equal(t, "configured-token", server.Password)
		assert.Equal(t, target.XrayUrl, server.XrayUrl)
	})

	t.Run("access token takes precedence over configured password", func(t *testing.T) {
		path := writePipfile(t, `[[source]]
name = "jfrog"
url = "https://acme.jfrog.io/artifactory/api/pypi/repo/simple"
`)
		withToken := *target
		withToken.AccessToken = "access-token" // #nosec G101 -- test fixture
		server, _, err := ResolvePipfileArtifactorySource(path, &withToken, "repo", nil)
		require.NoError(t, err)
		assert.Equal(t, "access-token", server.AccessToken)
		assert.Empty(t, server.Password)
	})

	t.Run("different endpoint fallback credentials are ignored", func(t *testing.T) {
		path := writePipfile(t, `[[source]]
name = "jfrog"
url = "https://acme.jfrog.io/artifactory/api/pypi/repo/simple"
`)
		credentialless := &config.ServerDetails{ArtifactoryUrl: target.ArtifactoryUrl}
		other := &config.ServerDetails{
			ArtifactoryUrl: "https://other.jfrog.io/artifactory/",
			User:           "wrong",
			Password:       "wrong-token", // #nosec G101 -- test fixture
		}
		server, _, err := ResolvePipfileArtifactorySource(path, credentialless, "repo", other)
		require.NoError(t, err)
		assert.Empty(t, server.User)
		assert.Empty(t, server.Password)
	})

	t.Run("unsafe repository name is rejected", func(t *testing.T) {
		path := writePipfile(t, "[packages]\nrequests = \"*\"\n")
		_, _, err := ResolvePipfileArtifactorySource(path, target, "..", nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid configured resolver")
	})

	t.Run("unset credential variable is an error", func(t *testing.T) {
		t.Setenv("PIPENV_TEST_USER", "user")
		path := writePipfile(t, `[[source]]
name = "jfrog"
url = "https://$PIPENV_TEST_USER:$PIPENV_MISSING_TOKEN@acme.jfrog.io/artifactory/api/pypi/repo/simple"
`)
		_, _, err := ResolvePipfileArtifactorySource(path, nil, "", nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "PIPENV_MISSING_TOKEN")
		assert.NotContains(t, err.Error(), "https://")
	})

	t.Run("encoded credentials remain decoded once", func(t *testing.T) {
		path := writePipfile(t, `[[source]]
name = "jfrog"
url = "https://user:p%40ss%2Fword@acme.jfrog.io/artifactory/api/pypi/repo/simple"
`)
		server, _, err := ResolvePipfileArtifactorySource(path, nil, "", nil)
		require.NoError(t, err)
		assert.Equal(t, "p@ss/word", server.Password)
	})

	t.Run("expanded credential may contain dollar sign", func(t *testing.T) {
		t.Setenv("PIPENV_DOLLAR_TOKEN", "tok$en")
		path := writePipfile(t, `[[source]]
name = "jfrog"
url = "https://user:$PIPENV_DOLLAR_TOKEN@acme.jfrog.io/artifactory/api/pypi/repo/simple"
`)
		server, _, err := ResolvePipfileArtifactorySource(path, nil, "", nil)
		require.NoError(t, err)
		assert.Equal(t, "tok$en", server.Password)
	})

	t.Run("dotenv credentials are expanded", func(t *testing.T) {
		path := writePipfile(t, `[[source]]
name = "jfrog"
url = "https://$PIPENV_DOTENV_USER:${PIPENV_DOTENV_TOKEN}@acme.jfrog.io/artifactory/api/pypi/repo/simple"
`)
		require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(path), ".env"),
			[]byte("PIPENV_DOTENV_USER=dotenv-user\nPIPENV_DOTENV_TOKEN=dotenv-token\n"), 0600)) // #nosec G101 -- test fixture
		server, _, err := ResolvePipfileArtifactorySource(path, nil, "", nil)
		require.NoError(t, err)
		assert.Equal(t, "dotenv-user", server.User)
		assert.Equal(t, "dotenv-token", server.Password)
	})

	t.Run("environment expansion follows platform syntax", func(t *testing.T) {
		environment := map[string]string{"PIPENV_WINDOWS_USER": "windows-user"}
		expanded, err := expandPipfileEnvVarsForOS(
			"https://%pipenv_windows_user%@acme.example.com/$PIPENV_WINDOWS_USER", "jfrog", environment, "windows")
		require.NoError(t, err)
		assert.Equal(t, "https://windows-user@acme.example.com/windows-user", expanded)

		expanded, err = expandPipfileEnvVarsForOS(
			"https://%PIPENV_WINDOWS_USER%@acme.example.com/$PIPENV_WINDOWS_USER", "jfrog", environment, "linux")
		require.NoError(t, err)
		assert.Equal(t, "https://%PIPENV_WINDOWS_USER%@acme.example.com/windows-user", expanded)
	})

	t.Run("Windows %% collapses to a literal percent, like ntpath.expandvars", func(t *testing.T) {
		expanded, err := expandPipfileEnvVarsForOS("https://acme.example.com/repo%%20name", "jfrog", nil, "windows")
		require.NoError(t, err)
		assert.Equal(t, "https://acme.example.com/repo%20name", expanded)
	})

	t.Run("adjacent Windows vars are parsed as two separate references", func(t *testing.T) {
		environment := map[string]string{"PIPENV_A": "aaa", "PIPENV_B": "bbb"}
		expanded, err := expandPipfileEnvVarsForOS("%PIPENV_A%%PIPENV_B%", "jfrog", environment, "windows")
		require.NoError(t, err)
		assert.Equal(t, "aaabbb", expanded)
	})
}

func TestParsePipConfigIndexUrl(t *testing.T) {
	cases := []struct {
		name        string
		content     string
		wantRepo    string
		wantArtURL  string
		wantUser    string
		wantNoMatch bool
		wantErr     string
	}{
		{
			name: "artifactory index-url with credentials",
			content: "[global]\n" +
				"index-url = https://admin:mytoken@myrt.jfrogdev.org/artifactory/api/pypi/my-pip-repo/simple\n",
			wantRepo:   "my-pip-repo",
			wantArtURL: "https://myrt.jfrogdev.org/artifactory/",
			wantUser:   "admin",
		},
		{
			name:        "plain pypi.org — not an artifactory URL",
			content:     "[global]\nindex-url = https://pypi.org/simple\n",
			wantNoMatch: true,
		},
		{
			name:        "no index-url key",
			content:     "[global]\ntimeout = 60\n",
			wantNoMatch: true,
		},
		{
			name:        "empty file",
			content:     "",
			wantNoMatch: true,
		},
		{
			name: "index-url with no credentials",
			content: "[global]\n" +
				"index-url = https://myrt.example.com/artifactory/api/pypi/libs-pypi/simple\n",
			wantRepo:   "libs-pypi",
			wantArtURL: "https://myrt.example.com/artifactory/",
		},
		{
			name: "only global index-url is used regardless of section order",
			content: "[install]\n" +
				"index-url = https://wrong.example.com/artifactory/api/pypi/wrong/simple\n" +
				"[global]\n" +
				"index-url = https://right.example.com/artifactory/api/pypi/right/simple\n",
			wantRepo:   "right",
			wantArtURL: "https://right.example.com/artifactory/",
		},
		{
			name: "incomplete URL credentials — username with no password",
			content: "[global]\n" +
				"index-url = https://admin@myrt.example.com/artifactory/api/pypi/libs-pypi/simple\n",
			wantErr: "incomplete URL credentials",
		},
		{
			name: "incomplete URL credentials — password with no username",
			content: "[global]\n" +
				"index-url = https://:mytoken@myrt.example.com/artifactory/api/pypi/libs-pypi/simple\n",
			wantErr: "incomplete URL credentials",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := os.CreateTemp(t.TempDir(), "pip.conf")
			require.NoError(t, err)
			_, err = f.WriteString(tc.content)
			require.NoError(t, err)
			require.NoError(t, f.Close())

			sd, repo, _, err := ParsePipConfigIndexUrl(f.Name())
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
				return
			}
			require.NoError(t, err)
			if tc.wantNoMatch {
				assert.Empty(t, repo)
				assert.Nil(t, sd)
				return
			}
			assert.Equal(t, tc.wantRepo, repo)
			require.NotNil(t, sd)
			assert.Equal(t, tc.wantArtURL, sd.ArtifactoryUrl)
			if tc.wantUser != "" {
				assert.Equal(t, tc.wantUser, sd.User)
			}
		})
	}
}

func TestParsePipConfigIndexUrlMissingFile(t *testing.T) {
	// A missing pip.conf is not an error — just returns nil/empty (graceful no-op).
	t.Setenv("PIP_CONFIG_FILE", "")
	sd, repo, _, err := ParsePipConfigIndexUrl("/nonexistent/path/pip.conf")
	require.NoError(t, err)
	assert.Empty(t, repo)
	assert.Nil(t, sd)
}

func TestParsePipConfigIndexUrlExplicitFailures(t *testing.T) {
	t.Run("missing explicit file is silently skipped, like pip's own PIP_CONFIG_FILE handling", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "missing-pip.conf")
		t.Setenv("PIP_CONFIG_FILE", path)
		sd, repo, _, err := ParsePipConfigIndexUrl(path)
		require.NoError(t, err)
		assert.Empty(t, repo)
		assert.Nil(t, sd)
	})

	t.Run("malformed explicit Artifactory URL", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "pip.conf")
		require.NoError(t, os.WriteFile(path, []byte("[global]\nindex-url = https://rt.example.com/artifactory/api/pypi/repo\n"), 0600))
		t.Setenv("PIP_CONFIG_FILE", path)
		_, _, _, err := ParsePipConfigIndexUrl(path)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "valid Artifactory PyPI URL")
		assert.Contains(t, err.Error(), path)
	})

	t.Run("malformed INI", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "pip.conf")
		require.NoError(t, os.WriteFile(path, []byte("[global\nindex-url = value\n"), 0600))
		t.Setenv("PIP_CONFIG_FILE", path)
		_, _, _, err := ParsePipConfigIndexUrl(path)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to parse")
	})

	t.Run("duplicate index-url within one [global] section is rejected, not silently collapsed", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "pip.conf")
		require.NoError(t, os.WriteFile(path, []byte(
			"[global]\nindex-url = https://a.example.com/artifactory/api/pypi/a/simple\nindex-url = https://b.example.com/artifactory/api/pypi/b/simple\n"), 0600))
		_, _, _, err := ParsePipConfigIndexUrl(path)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "index-url more than once")
	})

	t.Run("case-colliding [global] sections are rejected, not silently collapsed", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "pip.conf")
		require.NoError(t, os.WriteFile(path, []byte(
			"[GLOBAL]\nindex-url = https://a.example.com/artifactory/api/pypi/a/simple\n[global]\nindex-url = https://b.example.com/artifactory/api/pypi/b/simple\n"), 0600))
		_, _, _, err := ParsePipConfigIndexUrl(path)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "[global] more than once")
	})
}

func TestDefaultPipConfPaths(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix pip config paths")
	}
	t.Run("legacy then modern, legacy first for lowest priority", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("XDG_CONFIG_HOME", "")
		t.Setenv("PIP_CONFIG_FILE", "")
		legacyPath := filepath.Join(home, ".pip", "pip.conf")
		modernPath := filepath.Join(home, ".config", "pip", "pip.conf")
		assert.Equal(t, []string{legacyPath, modernPath}, DefaultPipConfPaths())
	})
	if runtime.GOOS == "darwin" {
		t.Run("macOS prefers Application Support only if it already exists", func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("PIP_CONFIG_FILE", "")
			legacyPath := filepath.Join(home, ".pip", "pip.conf")
			xdgModernPath := filepath.Join(home, ".config", "pip", "pip.conf")
			assert.Equal(t, []string{legacyPath, xdgModernPath}, DefaultPipConfPaths(),
				"falls back to ~/.config when Application Support/pip doesn't exist")

			appSupportDir := filepath.Join(home, "Library", "Application Support", "pip")
			require.NoError(t, os.MkdirAll(appSupportDir, 0700))
			appSupportPath := filepath.Join(appSupportDir, "pip.conf")
			assert.Equal(t, []string{legacyPath, appSupportPath}, DefaultPipConfPaths(),
				"prefers Application Support once the directory exists")
		})
	}
	t.Run("PIP_CONFIG_FILE overrides both when it exists", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		envPath := filepath.Join(t.TempDir(), "explicit-pip.conf")
		require.NoError(t, os.WriteFile(envPath, nil, 0600))
		t.Setenv("PIP_CONFIG_FILE", envPath)
		assert.Equal(t, []string{envPath}, DefaultPipConfPaths(),
			"legacy/modern are skipped entirely once PIP_CONFIG_FILE resolves to an existing file")
	})
	t.Run("PIP_CONFIG_FILE appended as override when file doesn't exist yet", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("XDG_CONFIG_HOME", "")
		envPath := filepath.Join(t.TempDir(), "not-yet-created.conf")
		t.Setenv("PIP_CONFIG_FILE", envPath)
		legacyPath := filepath.Join(home, ".pip", "pip.conf")
		modernPath := filepath.Join(home, ".config", "pip", "pip.conf")
		assert.Equal(t, []string{legacyPath, modernPath, envPath}, DefaultPipConfPaths())
	})
}

func TestParsePipConfigIndexUrlMergesAcrossPaths(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "legacy.conf")
	modern := filepath.Join(dir, "modern.conf")
	require.NoError(t, os.WriteFile(legacy, []byte(
		"[global]\nindex-url = https://legacy.example.com/artifactory/api/pypi/legacy-repo/simple\n"), 0600))

	t.Run("modern overrides legacy when both define index-url", func(t *testing.T) {
		require.NoError(t, os.WriteFile(modern, []byte(
			"[global]\nindex-url = https://modern.example.com/artifactory/api/pypi/modern-repo/simple\n"), 0600))
		sd, repo, sourcePath, err := ParsePipConfigIndexUrl(legacy, modern)
		require.NoError(t, err)
		require.NotNil(t, sd)
		assert.Equal(t, "modern-repo", repo)
		assert.Equal(t, modern, sourcePath)
	})

	t.Run("legacy value survives when modern file has no index-url", func(t *testing.T) {
		require.NoError(t, os.WriteFile(modern, []byte("[global]\ntimeout = 60\n"), 0600))
		sd, repo, sourcePath, err := ParsePipConfigIndexUrl(legacy, modern)
		require.NoError(t, err)
		require.NotNil(t, sd)
		assert.Equal(t, "legacy-repo", repo)
		assert.Equal(t, legacy, sourcePath)
	})

	t.Run("missing files are skipped without error", func(t *testing.T) {
		sd, repo, sourcePath, err := ParsePipConfigIndexUrl(filepath.Join(dir, "missing.conf"), legacy)
		require.NoError(t, err)
		require.NotNil(t, sd)
		assert.Equal(t, "legacy-repo", repo)
		assert.Equal(t, legacy, sourcePath)
	})
}

func TestParsePyprojectArtifactorySource(t *testing.T) {
	cases := []struct {
		name        string
		content     string
		noFile      bool
		wantRepo    string
		wantArtURL  string
		wantUser    string
		wantNoMatch bool
		wantErr     string
	}{
		{
			name:        "missing pyproject.toml",
			noFile:      true,
			wantNoMatch: true,
		},
		{
			name:        "no [[tool.poetry.source]] key",
			content:     "[tool.poetry]\nname = \"proj\"\n",
			wantNoMatch: true,
		},
		{
			name: "single artifactory source, no credentials",
			content: "[[tool.poetry.source]]\n" +
				"name = \"jfrog\"\n" +
				"url = \"https://myrt.example.com/artifactory/api/pypi/libs-pypi/simple\"\n",
			wantRepo:   "libs-pypi",
			wantArtURL: "https://myrt.example.com/artifactory/",
		},
		{
			name: "single artifactory source, with credentials",
			content: "[[tool.poetry.source]]\n" +
				"name = \"jfrog\"\n" +
				"url = \"https://admin:mytoken@myrt.example.com/artifactory/api/pypi/libs-pypi/simple\"\n",
			wantRepo:   "libs-pypi",
			wantArtURL: "https://myrt.example.com/artifactory/",
			wantUser:   "admin",
		},
		{
			name: "non-artifactory source is not a match",
			content: "[[tool.poetry.source]]\n" +
				"name = \"pypi\"\n" +
				"url = \"https://pypi.org/simple\"\n",
			wantNoMatch: true,
		},
		{
			name: "incomplete URL credentials — username with no password",
			content: "[[tool.poetry.source]]\n" +
				"name = \"jfrog\"\n" +
				"url = \"https://admin@myrt.example.com/artifactory/api/pypi/libs-pypi/simple\"\n",
			wantErr: "incomplete URL credentials",
		},
		{
			name: "incomplete URL credentials — password with no username",
			content: "[[tool.poetry.source]]\n" +
				"name = \"jfrog\"\n" +
				"url = \"https://:mytoken@myrt.example.com/artifactory/api/pypi/libs-pypi/simple\"\n",
			wantErr: "incomplete URL credentials",
		},
		{
			name: "multiple artifactory-shaped sources is ambiguous",
			content: "[[tool.poetry.source]]\n" +
				"name = \"jfrog-old\"\n" +
				"url = \"https://old.example.com/artifactory/api/pypi/old-repo/simple\"\n" +
				"[[tool.poetry.source]]\n" +
				"name = \"jfrog-new\"\n" +
				"url = \"https://new.example.com/artifactory/api/pypi/new-repo/simple\"\n",
			wantErr: "multiple Artifactory",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			if !tc.noFile {
				require.NoError(t, os.WriteFile("pyproject.toml", []byte(tc.content), 0600))
			}

			sd, repo, err := ParsePyprojectArtifactorySource()
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
				return
			}
			require.NoError(t, err)
			if tc.wantNoMatch {
				assert.Empty(t, repo)
				assert.Nil(t, sd)
				return
			}
			assert.Equal(t, tc.wantRepo, repo)
			require.NotNil(t, sd)
			assert.Equal(t, tc.wantArtURL, sd.ArtifactoryUrl)
			if tc.wantUser != "" {
				assert.Equal(t, tc.wantUser, sd.User)
			}
		})
	}
}

func TestRunPipenvInstallNonCurationKeepsExistingInvocation(t *testing.T) {
	fakeDir := t.TempDir()
	writeFakeExecutable(t, fakeDir, "pipenv",
		"#!/bin/sh\nprintf '%s\\n' \"$@\" > pipenv-args.txt\nprintf '%s' \"$PIPENV_SKIP_LOCK\" > pipenv-skip-lock.txt\n",
		"@echo off\necho %* > pipenv-args.txt\necho %PIPENV_SKIP_LOCK% > pipenv-skip-lock.txt\n",
	)
	t.Chdir(t.TempDir())
	t.Setenv("PIPENV_SKIP_LOCK", "1")

	server := &config.ServerDetails{ArtifactoryUrl: "https://rt.example.com/artifactory/"}
	require.NoError(t, runPipenvInstallFromRemoteRegistry(server, "repo", false))

	args, err := os.ReadFile("pipenv-args.txt")
	require.NoError(t, err)
	assert.Contains(t, string(args), "install")
	assert.Contains(t, string(args), "-d")
	assert.Contains(t, string(args), "--pypi-mirror")
	assert.Contains(t, string(args), "/api/pypi/repo/simple")
	skipLock, err := os.ReadFile("pipenv-skip-lock.txt")
	require.NoError(t, err)
	assert.Equal(t, "1", strings.TrimSpace(string(skipLock)))
}

func TestRunPipenvInstallFromRemoteRegistryCurationVersionGate(t *testing.T) {
	// A pipenv below the minimum version must be rejected before any install attempt.
	fakeDir := t.TempDir()
	writeFakeExecutable(t, fakeDir, "pipenv",
		"#!/bin/sh\necho 'pipenv, version 2021.5.29'\n",
		"@echo off\necho pipenv, version 2021.5.29\n",
	)
	err := runPipenvInstallFromRemoteRegistry(nil, "my-repo", true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), CurationPipenvMinimumVersion)
}

func TestRunPipenvInstallFromRemoteRegistryCuration403Detection(t *testing.T) {
	// Pipenv emits "HTTP error 403" during install of a blocked package.
	// build-info-go's IsForbiddenOutput has no "pipenv" case, so we check the
	// pattern directly.
	fakeDir := t.TempDir()
	writeFakeExecutable(t, fakeDir, "pipenv",
		"#!/bin/sh\n"+
			"if [ \"$1\" = \"--version\" ]; then echo 'pipenv, version 2025.0.0'; exit 0; fi\n"+
			"echo 'CRITICAL:pipenv.patched.pip._internal.network.download:HTTP error 403 while getting https://rt.example.com/api/pypi/repo/simple/urllib3/'\n"+
			"echo '[ResolutionFailure]: ...'\n"+
			"exit 1\n",
		"@echo off\n"+
			"if \"%1\"==\"--version\" (echo pipenv, version 2025.0.0 & exit /b 0)\n"+
			"echo HTTP error 403 while getting https://rt.example.com/api/pypi/repo/simple/urllib3/\n"+
			"exit /b 1\n",
	)
	origPath := os.Getenv("PATH")
	t.Setenv("PATH", fakeDir+string(os.PathListSeparator)+origPath)

	wd := t.TempDir()
	origWd, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(wd))
	defer func() { _ = os.Chdir(origWd) }()
	require.NoError(t, os.WriteFile(pipfileFile, []byte("[[source]]\nname = \"pypi\"\nurl = \"https://pypi.org/simple\"\n"), 0600))

	sd := &config.ServerDetails{ArtifactoryUrl: "https://rt.example.com/artifactory/"}
	err = runPipenvInstallFromRemoteRegistry(sd, "repo", true)
	require.Error(t, err)
	// Must contain the user-facing curation message, not just a raw install error.
	assert.Contains(t, err.Error(), "Failed to retrieve the dependencies tree")
}

func TestRunPipenvInstallFromRemoteRegistryNoLockFileSucceeds(t *testing.T) {
	// Unlike the earlier (incorrect) assumption, 'pipenv install' does NOT need a
	// pre-existing Pipfile.lock for curation. --pypi-mirror points at the audit
	// pass-through endpoint, which — like pip's and poetry's pass-through routes —
	// always returns the artifact (200) regardless of policy. So pipenv's internal
	// auto-lock-on-install (triggered when Pipfile.lock is missing) succeeds even
	// though it downloads wheels to compute hashes.
	fakeDir := t.TempDir()
	writeFakeExecutable(t, fakeDir, "pipenv",
		"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'pipenv, version 2025.0.0'; exit 0; fi\nif [ \"$1\" = \"lock\" ]; then echo '{}' > Pipfile.lock; fi\nexit 0\n",
		"@echo off\nif \"%1\"==\"--version\" (echo pipenv, version 2025.0.0 & exit /b 0)\nif \"%1\"==\"lock\" (echo {}> Pipfile.lock)\nexit /b 0\n",
	)
	origPath := os.Getenv("PATH")
	t.Setenv("PATH", fakeDir+string(os.PathListSeparator)+origPath)

	// Run in a directory with NO Pipfile.lock — must not error just because of that.
	wd := t.TempDir()
	origWd, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(wd))
	defer func() { _ = os.Chdir(origWd) }()
	require.NoError(t, os.WriteFile(pipfileFile, []byte("[[source]]\nname = \"pypi\"\nurl = \"https://pypi.org/simple\"\n"), 0600))

	sd := &config.ServerDetails{ArtifactoryUrl: "https://rt.example.com/artifactory/"}
	require.NoError(t, runPipenvInstallFromRemoteRegistry(sd, "repo", true))
}

func TestRunPipenvInstallFromRemoteRegistryReturnsCvsBlockedError(t *testing.T) {
	// When pipenv's internal pip emits a CVS-filtered error ("No matching distribution
	// found" / "Could not find a version that satisfies the requirement"),
	// runPipenvInstallFromRemoteRegistry must wrap it as *CvsBlockedError so that
	// the curation-audit command can run the metadata-API fallback instead of
	// aborting with no report.
	fakeDir := t.TempDir()
	writeFakeExecutable(t, fakeDir, "pipenv",
		"#!/bin/sh\n"+
			"if [ \"$1\" = \"--version\" ]; then echo 'pipenv, version 2025.0.0'; exit 0; fi\n"+
			"echo 'CRITICAL:pipenv.patched.pip._internal.resolution.resolvelib.factory:Could not find a version that satisfies the requirement urllib3==2.0.7 (from versions: none)'\n"+
			"echo 'ERROR: No matching distribution found for urllib3==2.0.7'\n"+
			"exit 1\n",
		"@echo off\n"+
			"if \"%1\"==\"--version\" (echo pipenv, version 2025.0.0 & exit /b 0)\n"+
			"echo Could not find a version that satisfies the requirement urllib3==2.0.7\n"+
			"echo ERROR: No matching distribution found for urllib3==2.0.7\n"+
			"exit /b 1\n",
	)
	origPath := os.Getenv("PATH")
	t.Setenv("PATH", fakeDir+string(os.PathListSeparator)+origPath)

	wd := t.TempDir()
	origWd, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(wd))
	defer func() { _ = os.Chdir(origWd) }()
	require.NoError(t, os.WriteFile(pipfileFile, []byte("[[source]]\nname = \"pypi\"\nurl = \"https://pypi.org/simple\"\n"), 0600))

	sd := &config.ServerDetails{ArtifactoryUrl: "https://rt.example.com/artifactory/"}
	err = runPipenvInstallFromRemoteRegistry(sd, "repo", true)
	require.Error(t, err)

	var cvsErr *CvsBlockedError
	require.ErrorAs(t, err, &cvsErr, "CVS-filtered pipenv error must be wrapped as *CvsBlockedError")
	require.Len(t, cvsErr.Packages, 1)
	assert.Equal(t, "urllib3", cvsErr.Packages[0].Name)
	assert.Equal(t, "2.0.7", cvsErr.Packages[0].Version)
}

func TestRunPipenvInstallKeepsCredentialsOutOfArgvAndErrors(t *testing.T) {
	fakeDir := t.TempDir()
	writeFakeExecutable(t, fakeDir, "pipenv",
		"#!/bin/sh\n"+
			"if [ \"$1\" = \"--version\" ]; then echo 'pipenv, version 2025.0.0'; exit 0; fi\n"+
			"printf '%s\\n' \"$@\" > pipenv-args.txt\n"+
			"printf 'PIPFILE=%s\\nSKIP=%s\\nIGNORE=%s\\n' \"$PIPENV_PIPFILE\" \"$PIPENV_SKIP_LOCK\" \"$PIPENV_IGNORE_PIPFILE\" > pipenv-env.txt\n"+
			"echo 'failed https://user:super-secret@rt.example.com/artifactory/api/curation/audit/api/pypi/repo/simple'\n"+
			"exit 1\n",
		"@echo off\n"+
			"if \"%1\"==\"--version\" (echo pipenv, version 2025.0.0 & exit /b 0)\n"+
			"echo %* > pipenv-args.txt\n"+
			"(echo PIPFILE=%PIPENV_PIPFILE%& echo SKIP=%PIPENV_SKIP_LOCK%& echo IGNORE=%PIPENV_IGNORE_PIPFILE%) > pipenv-env.txt\n"+
			"echo failed https://user:super-secret@rt.example.com/artifactory/api/curation/audit/api/pypi/repo/simple\n"+
			"exit /b 1\n",
	)
	t.Setenv("PATH", fakeDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Chdir(t.TempDir())
	require.NoError(t, os.WriteFile(pipfileFile, []byte("[[source]]\nname = \"pypi\"\nurl = \"https://pypi.org/simple\"\n"), 0644))
	t.Setenv("PIPENV_PIPFILE", filepath.Join(t.TempDir(), "untrusted-Pipfile"))
	t.Setenv("PIPENV_SKIP_LOCK", "1")
	t.Setenv("PIPENV_IGNORE_PIPFILE", "1")

	server := &config.ServerDetails{
		ArtifactoryUrl: "https://rt.example.com/artifactory/",
		User:           "user",
		Password:       "super-secret", // #nosec G101 -- test fixture
	}
	err := runPipenvInstallFromRemoteRegistry(server, "repo", true)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "super-secret")

	args, readErr := os.ReadFile("pipenv-args.txt")
	require.NoError(t, readErr)
	assert.NotContains(t, string(args), "super-secret")
	assert.NotContains(t, string(args), "https://")

	environment, readErr := os.ReadFile("pipenv-env.txt")
	require.NoError(t, readErr)
	absolutePipfile, absErr := filepath.Abs(pipfileFile)
	require.NoError(t, absErr)
	assert.Contains(t, string(environment), "PIPFILE="+absolutePipfile)
	assert.Contains(t, string(environment), "SKIP=")
	assert.NotContains(t, string(environment), "SKIP=1")
	assert.Contains(t, string(environment), "IGNORE=")
	assert.NotContains(t, string(environment), "IGNORE=1")

	content, readErr := os.ReadFile(pipfileFile)
	require.NoError(t, readErr)
	assert.Contains(t, string(content), "super-secret")
	info, statErr := os.Stat(pipfileFile)
	require.NoError(t, statErr)
	if runtime.GOOS != "windows" {
		// Windows/NTFS has no owner-only permission bits to assert on; os.Chmod
		// there only toggles the read-only attribute, so Perm() always reports 0666.
		assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
	}
}

func TestProtectPipenvCurationEnvironment(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("PIPENV_PIPFILE", "outside/Pipfile")
	t.Setenv("PIPENV_SKIP_LOCK", "1")
	t.Setenv("PIPENV_IGNORE_PIPFILE", "1")

	restore, err := protectPipenvCurationEnvironment(pipfileFile)
	require.NoError(t, err)
	absolutePipfile, err := filepath.Abs(pipfileFile)
	require.NoError(t, err)
	assert.Equal(t, absolutePipfile, os.Getenv("PIPENV_PIPFILE"))
	_, skipLockPresent := os.LookupEnv("PIPENV_SKIP_LOCK")
	assert.False(t, skipLockPresent)
	_, ignorePipfilePresent := os.LookupEnv("PIPENV_IGNORE_PIPFILE")
	assert.False(t, ignorePipfilePresent)

	require.NoError(t, restore())
	assert.Equal(t, "outside/Pipfile", os.Getenv("PIPENV_PIPFILE"))
	assert.Equal(t, "1", os.Getenv("PIPENV_SKIP_LOCK"))
	assert.Equal(t, "1", os.Getenv("PIPENV_IGNORE_PIPFILE"))
}

const (
	testPipenvRepoURL     = "https://rt.example.com/artifactory/api/pypi/repo/simple"
	testPipenvCurationURL = "https://user:secret@rt.example.com/artifactory/api/curation/audit/api/pypi/repo/simple" // #nosec G101 -- test fixture
	testPipenvPassword    = "secret"                                                                                 // #nosec G101 -- test fixture
)

// testPipenvUserLock is a user's Pipfile.lock with index, git, local, Windows-only and dev packages.
const testPipenvUserLock = `{
    "_meta": {
        "hash": {"sha256": "abc"},
        "pipfile-spec": 6,
        "requires": {"python_version": "3.13"},
        "sources": [
            {"name": "artifactory", "url": "https://rt.example.com/artifactory/api/pypi/repo/simple", "verify_ssl": true},
            {"name": "internal", "url": "https://rt.example.com/artifactory/api/pypi/internal/simple", "verify_ssl": true}
        ]
    },
    "default": {
        "requests": {"hashes": ["sha256:aaa"], "index": "artifactory", "markers": "python_version >= '3.8'", "version": "==2.32.3"},
        "colorama": {"hashes": ["sha256:bbb"], "index": "artifactory", "markers": "sys_platform == 'win32'", "version": "==0.4.6"},
        "six": {"git": "https://github.com/benjaminp/six.git", "ref": "65486e4383f9f411da95937451205d3c7b61b9e1"},
        "mylib": {"editable": true, "path": "./mylib"}
    },
    "develop": {
        "requests": {"hashes": ["sha256:aaa"], "index": "artifactory", "markers": "python_version >= '3.8'", "version": "==2.32.3"},
        "pytest": {"hashes": ["sha256:ccc"], "index": "internal", "version": "==8.3.4"}
    }
}`

const testPipenvPipfile = `[[source]]
name = "artifactory"
url = "https://rt.example.com/artifactory/api/pypi/repo/simple"
verify_ssl = true

[packages]
requests = "*"
colorama = {version = "*", markers = "sys_platform == 'win32'"}
six = {git = "https://github.com/benjaminp/six.git"}
mylib = {path = "./mylib", editable = true}

[dev-packages]
pytest = "*"
`

func testCurationReportInfo(name, version, fileName string) pypiReportInfo {
	return pypiReportInfo{
		DownloadInfo: pypiDownloadInfo{Url: "https://rt.example.com/artifactory/api/curation/audit/api/pypi/repo/packages/" + fileName},
		MetaData:     pypiMetaData{Name: name, Version: version},
		Requested:    true,
	}
}

func testPipenvReport(infos ...pypiReportInfo) pypiReport {
	return pypiReport{Install: infos, Environment: testPipReportEnvironment}
}

func readTestLock(t *testing.T, content string) pipenvLock {
	t.Helper()
	lock := pipenvLock{}
	require.NoError(t, json.Unmarshal([]byte(content), &lock))
	return lock
}

func TestBuildPipenvCurationLocks(t *testing.T) {
	indexLock, directLock := buildPipenvCurationLocks(readTestLock(t, testPipenvUserLock), testPipenvCurationURL, true)

	for _, lock := range []pipenvLock{indexLock, directLock} {
		meta := lock.section(pipenvLockMetaKey)
		assert.Equal(t, []any{map[string]any{"name": pipenvCurationSourceName, "url": testPipenvCurationURL, "verify_ssl": true}}, meta["sources"],
			"the temp lock must have the curation endpoint as its only source")
		assert.Equal(t, map[string]any{"sha256": "abc"}, meta["hash"])
		assert.Equal(t, map[string]any{"python_version": "3.13"}, meta["requires"])
	}

	assert.ElementsMatch(t, []string{"requests", "colorama"}, keysOf(indexLock.section("default")))
	assert.ElementsMatch(t, []string{"requests", "pytest"}, keysOf(indexLock.section("develop")))
	assert.ElementsMatch(t, []string{"six", "mylib"}, keysOf(directLock.section("default")))
	assert.Empty(t, directLock.section("develop"))

	for _, lock := range []pipenvLock{indexLock, directLock} {
		for _, section := range pipenvLockSections {
			for name, value := range lock.section(section.name) {
				entry, ok := value.(map[string]any)
				require.True(t, ok, "%s must be an object", name)
				assert.NotContains(t, entry, "hashes", "%s must have no hashes", name)
				assert.NotContains(t, entry, "index", "%s must have no index", name)
			}
		}
	}
	assert.Equal(t, map[string]any{"markers": "sys_platform == 'win32'", "version": "==0.4.6"}, indexLock.section("default")["colorama"])
	assert.Equal(t, map[string]any{"git": "https://github.com/benjaminp/six.git", "ref": "65486e4383f9f411da95937451205d3c7b61b9e1"}, directLock.section("default")["six"])
	assert.Equal(t, map[string]any{"editable": true, "path": "./mylib"}, directLock.section("default")["mylib"])
}

func TestPipenvCurationVerifySSL(t *testing.T) {
	source := func(name, sourceURL, verifySSL string) string {
		return fmt.Sprintf("[[source]]\nname = %q\nurl = %q\n%s\n", name, sourceURL, verifySSL)
	}
	const legacyURL = "https://legacy.example/simple"
	otherRepoURL := strings.Replace(testPipenvCurationURL, "/repo/", "/other-repo/", 1)
	require.NotEqual(t, testPipenvCurationURL, otherRepoURL)
	const on, off = "verify_ssl = true", "verify_ssl = false"
	for _, tc := range []struct {
		name, pipfile string
		expected      bool
	}{
		{name: "turned off", pipfile: source("rt", testPipenvCurationURL, off)},
		{name: "turned on", pipfile: source("rt", testPipenvCurationURL, on), expected: true},
		{name: "not set", pipfile: source("rt", testPipenvCurationURL, ""), expected: true},
		{name: "an unused first source turns it off", pipfile: source("legacy", legacyURL, off) + source("rt", testPipenvCurationURL, on), expected: true},
		{name: "an unused first source turns it on", pipfile: source("legacy", legacyURL, on) + source("rt", testPipenvCurationURL, off)},
		{name: "the first of two curation sources turns it off", pipfile: source("a", testPipenvCurationURL, off) + source("b", testPipenvCurationURL, on)},
		{name: "an unused source on the same host turns it off", pipfile: source("rt", testPipenvCurationURL, on) + source("other", otherRepoURL, off)},
		{name: "the second of two curation sources turns it off", pipfile: source("a", testPipenvCurationURL, on) + source("b", testPipenvCurationURL, off)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pipfilePath := filepath.Join(t.TempDir(), pipfileFile)
			require.NoError(t, os.WriteFile(pipfilePath, []byte(tc.pipfile), 0600))
			verifySSL, err := pipenvCurationVerifySSL(pipfilePath, testPipenvCurationURL)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, verifySSL)
		})
	}
}

func TestPipenvCurationDryRunKeepsVerifySSL(t *testing.T) {
	// The packages use the second source, so the first one's verify_ssl must not reach curation.
	for _, verifySSL := range []bool{true, false} {
		t.Run(fmt.Sprintf("verify_ssl %t", verifySSL), func(t *testing.T) {
			stateDir := writeDryRunFakePipenv(t)
			setupPipenvDryRunProject(t, stateDir, true)
			sources := fmt.Sprintf(`[[source]]
name = "legacy"
url = "https://legacy.example/simple"
verify_ssl = %t

[[source]]
name = "rt"
url = "https://rt.example.com/artifactory/api/pypi/repo/simple"
verify_ssl = %t
`, !verifySSL, verifySSL)
			require.NoError(t, os.WriteFile(pipfileFile, []byte(sources+"\n[packages]\nrequests = {version = \"*\", index = \"rt\"}\n"), 0600))
			lock := fmt.Sprintf(`{"_meta": {"sources": [{"name": "legacy", "url": "https://legacy.example/simple", "verify_ssl": %t}, {"name": "rt", "url": "https://rt.example.com/artifactory/api/pypi/repo/simple", "verify_ssl": %t}]},
"default": {"requests": {"index": "rt", "version": "==2.32.3"}}, "develop": {}}`, !verifySSL, verifySSL)
			require.NoError(t, os.WriteFile(pipfileLockFile, []byte(lock), 0600))

			require.NoError(t, runTestPipenvCuration(t))
			synced := readTestLock(t, readStateFile(t, stateDir, "synced-lock-1.json"))
			assert.Equal(t, []any{map[string]any{"name": pipenvCurationSourceName, "url": testPipenvCurationURL, "verify_ssl": verifySSL}},
				synced.section(pipenvLockMetaKey)["sources"])
		})
	}
}

func keysOf(entries map[string]any) (keys []string) {
	for key := range entries {
		keys = append(keys, key)
	}
	return
}

func TestCheckPipenvReportCoversLock(t *testing.T) {
	userLock := readTestLock(t, testPipenvUserLock)
	requests := testCurationReportInfo("requests", "2.32.3", "requests-2.32.3-py3-none-any.whl")
	pytest := testCurationReportInfo("pytest", "8.3.4", "pytest-8.3.4-py3-none-any.whl")

	t.Run("all resolved, marker-excluded package skipped", func(t *testing.T) {
		// colorama is Windows-only; six (git) and mylib (local) can have other names in the report.
		report := testPipenvReport(requests, pytest)
		assert.NoError(t, checkPipenvReportCoversLock(userLock, &report))
	})

	t.Run("missing index package fails", func(t *testing.T) {
		report := testPipenvReport(requests)
		err := checkPipenvReportCoversLock(userLock, &report)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "locked packages missing from the resolved dependencies: ")
		assert.Contains(t, err.Error(), "pytest")
	})

	t.Run("marker that applies here is not skipped", func(t *testing.T) {
		report := pypiReport{Install: []pypiReportInfo{pytest}, Environment: map[string]string{"python_version": "3.13", "sys_platform": "win32"}}
		err := checkPipenvReportCoversLock(userLock, &report)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "colorama, requests")
	})

	t.Run("names are compared normalized", func(t *testing.T) {
		lock := readTestLock(t, `{"default": {"typing_extensions": {"version": "==4.12.2"}}}`)
		report := testPipenvReport(testCurationReportInfo("Typing-Extensions", "4.12.2", "typing_extensions-4.12.2-py3-none-any.whl"))
		assert.NoError(t, checkPipenvReportCoversLock(lock, &report))
	})
}

func TestMergePipReport(t *testing.T) {
	requests := testCurationReportInfo("requests", "2.32.3", "requests-2.32.3-py3-none-any.whl")
	pytest := testCurationReportInfo("pytest", "8.3.4", "pytest-8.3.4-py3-none-any.whl")
	merged := &pypiReport{}
	seen := map[string]bool{}
	first, second := testPipenvReport(requests), testPipenvReport(requests, pytest)
	mergePipReport(merged, &first, seen)
	mergePipReport(merged, &second, seen)
	assert.Equal(t, []pypiReportInfo{requests, pytest}, merged.Install)
	assert.Equal(t, testPipReportEnvironment, merged.Environment)

	dotted := testPipenvReport(testCurationReportInfo("ruamel.yaml", "0.18.6", "ruamel.yaml-0.18.6-py3-none-any.whl"))
	mergePipReport(merged, &dotted, seen)
	assert.Equal(t, "ruamel-yaml:0.18.6", merged.Install[2].graphKey(), "the key of its download URL")
}

func TestIsolatePipenvEnvironment(t *testing.T) {
	workDir := t.TempDir()
	t.Chdir(workDir)
	t.Setenv("VIRTUAL_ENV", "/home/user/venv")
	t.Setenv("PIPENV_ACTIVE", "1")
	t.Setenv("PIPENV_QUIET", "1")
	t.Setenv("PIP_TARGET", "/home/user/target")
	t.Setenv("PIP_PREFIX", "/home/user/prefix")
	t.Setenv("PIP_CONFIG_FILE", "/home/user/pip.conf")
	t.Setenv("PIPENV_SKIP_LOCK", "1")
	t.Setenv("PIPENV_DONT_LOAD_ENV", "0")
	t.Setenv("PIPENV_DOTENV_LOCATION", "")
	t.Setenv("PIPENV_CACHE_DIR", "/home/user/.cache/pipenv")
	t.Setenv("WORKON_HOME", "/home/user/.virtualenvs")
	t.Setenv("XDG_CACHE_HOME", "/home/user/.cache")
	t.Setenv("PYTHONPYCACHEPREFIX", "/home/user/.pycache")
	movesFilesOut := []string{"PIPENV_CUSTOM_VENV_NAME", "VIRTUALENV_APP_DATA", "PIP_SRC", "PIP_SRC_DIR"}
	for _, name := range movesFilesOut {
		t.Setenv(name, "/home/user/outside")
	}

	environment, err := pipenvCurationEnvironment(pipfileFile)
	require.NoError(t, err)
	environment, err = isolatePipenvEnvironment(environment)
	require.NoError(t, err)
	values := map[string][]string{}
	for _, entry := range environment {
		name, value, _ := strings.Cut(entry, "=")
		values[strings.ToUpper(name)] = append(values[strings.ToUpper(name)], value)
	}
	// On macOS the temp dir is a symlink, so use the path filepath.Abs returns.
	absWorkDir, err := filepath.Abs(".")
	require.NoError(t, err)
	for name, expected := range map[string]string{
		"PIPENV_PIPFILE":            filepath.Join(absWorkDir, pipfileFile),
		"WORKON_HOME":               filepath.Join(absWorkDir, pipenvVenvsDirName),
		"PIPENV_IGNORE_VIRTUALENVS": "1",
		"PIPENV_DONT_LOAD_ENV":      "1",
		"PIPENV_CACHE_DIR":          filepath.Join(absWorkDir, pipenvCurationCacheDirName),
		"XDG_CACHE_HOME":            filepath.Join(absWorkDir, pipenvCurationCacheDirName),
		"PIP_NO_CACHE_DIR":          "1",
		"PIP_CONFIG_FILE":           "/home/user/pip.conf", // kept, as before
		"TMPDIR":                    filepath.Join(absWorkDir, curationPipTempDirName),
		"PYTHONPYCACHEPREFIX":       filepath.Join(absWorkDir, pipenvCurationCacheDirName, "pycache"),
	} {
		assert.Equal(t, []string{expected}, values[name], name)
	}
	for _, name := range append(movesFilesOut, "VIRTUAL_ENV", "PIPENV_ACTIVE", "PIPENV_QUIET", "PIP_TARGET", "PIP_PREFIX", "PIPENV_SKIP_LOCK", "PIPENV_IGNORE_PIPFILE") {
		assert.NotContains(t, values, name)
	}
}

func TestLinkGitCache(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks on Windows needs extra permissions, and git has no login cache there")
	}
	userCacheDir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", userCacheDir)
	cacheDir := filepath.Join(t.TempDir(), "cache")
	linkGitCache(cacheDir)
	assert.NoDirExists(t, cacheDir, "nothing to link")

	login := filepath.Join(userCacheDir, "git", "credential", "socket")
	require.NoError(t, os.MkdirAll(filepath.Dir(login), 0700))
	require.NoError(t, os.WriteFile(login, nil, 0600))
	linkGitCache(cacheDir)
	linkGitCache(cacheDir)
	assert.FileExists(t, filepath.Join(cacheDir, "git", "credential", "socket"))

	require.NoError(t, removePythonTempDir(cacheDir))
	assert.NoDirExists(t, cacheDir)
	assert.FileExists(t, login, "removing the temp dir keeps the user's git cache")
}

func TestPipenvUserPython(t *testing.T) {
	newVenv := func(t *testing.T, dir string) (python string) {
		python = filepath.Join(dir, "bin", "python")
		if runtime.GOOS == "windows" {
			python = filepath.Join(dir, "Scripts", "python.exe")
		}
		require.NoError(t, os.MkdirAll(filepath.Dir(python), 0700))
		require.NoError(t, os.WriteFile(python, nil, 0600))
		return
	}
	setup := func(t *testing.T) (projectDir, activeVenv, activePython string) {
		for _, name := range []string{"VIRTUAL_ENV", "PIPENV_ACTIVE", "PIPENV_IGNORE_VIRTUALENVS", "PIPENV_DONT_LOAD_ENV", "PIPENV_DOTENV_LOCATION"} {
			t.Setenv(name, "")
		}
		// No folder of pipenv venvs, so pipenv isn't asked.
		t.Setenv("WORKON_HOME", filepath.Join(t.TempDir(), "missing"))
		activeVenv = t.TempDir()
		return t.TempDir(), activeVenv, newVenv(t, activeVenv)
	}

	t.Run("no venv", func(t *testing.T) {
		projectDir, _, _ := setup(t)
		assert.Empty(t, pipenvUserPython(projectDir))
	})
	t.Run("active venv, before the project's", func(t *testing.T) {
		projectDir, activeVenv, activePython := setup(t)
		newVenv(t, filepath.Join(projectDir, ".venv"))
		t.Setenv("VIRTUAL_ENV", activeVenv)
		assert.Equal(t, activePython, pipenvUserPython(projectDir))
	})
	for _, name := range []string{"PIPENV_ACTIVE", "PIPENV_IGNORE_VIRTUALENVS"} {
		t.Run("active venv not used with "+name, func(t *testing.T) {
			projectDir, activeVenv, activePython := setup(t)
			t.Setenv("VIRTUAL_ENV", activeVenv)
			t.Setenv(name, "1")
			assert.Empty(t, pipenvUserPython(projectDir))
			projectPython := newVenv(t, filepath.Join(projectDir, ".venv"))
			assert.Equal(t, projectPython, pipenvUserPython(projectDir))
			t.Setenv(name, "0")
			assert.Equal(t, activePython, pipenvUserPython(projectDir))
		})
	}
	t.Run(".venv file with a path", func(t *testing.T) {
		projectDir, activeVenv, activePython := setup(t)
		require.NoError(t, os.WriteFile(filepath.Join(projectDir, ".venv"), []byte(activeVenv+"\n"), 0600))
		assert.Equal(t, activePython, pipenvUserPython(projectDir))
	})
	t.Run(".venv file with a relative path", func(t *testing.T) {
		projectDir, _, _ := setup(t)
		python := newVenv(t, filepath.Join(projectDir, "envs", "dev"))
		require.NoError(t, os.WriteFile(filepath.Join(projectDir, ".venv"), []byte("envs/dev"), 0600))
		assert.Equal(t, python, pipenvUserPython(projectDir))
	})
	t.Run(".venv file with a name", func(t *testing.T) {
		projectDir, _, _ := setup(t)
		require.NoError(t, os.WriteFile(filepath.Join(projectDir, ".venv"), []byte("dev"), 0600))
		assert.Empty(t, pipenvUserPython(projectDir))
	})
	t.Run("venv created by pipenv", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("the fake pipenv is a shell script")
		}
		projectDir, managedVenv, managedPython := setup(t)
		venvsHome := filepath.Join(t.TempDir(), "virtualenvs")
		t.Setenv("WORKON_HOME", venvsHome)
		callsFile := filepath.Join(t.TempDir(), "calls.txt")
		t.Setenv("FAKE_PIPENV_CALLS", callsFile)
		t.Setenv("FAKE_PIPENV_VENV", managedVenv)
		t.Setenv("PIPENV_PIPFILE", "/home/user/other/Pipfile")
		writeFakeExecutable(t, t.TempDir(), "pipenv", `#!/bin/sh
echo "$* in $(basename "$PWD"), PIPENV_PIPFILE=$PIPENV_PIPFILE" >> "$FAKE_PIPENV_CALLS"
echo "a warning" >&2
[ -n "$FAKE_PIPENV_VENV" ] || exit 1
echo "$FAKE_PIPENV_VENV"
`, "")

		assert.Empty(t, pipenvUserPython(projectDir))
		assert.NoFileExists(t, callsFile, "pipenv would create the missing folder of its venvs")
		assert.NoDirExists(t, venvsHome)

		require.NoError(t, os.Mkdir(venvsHome, 0700))
		assert.Equal(t, managedPython, pipenvUserPython(projectDir))
		assert.Equal(t, "--venv in "+filepath.Base(projectDir)+", PIPENV_PIPFILE=\n", readStateFileAt(t, callsFile))

		dotenvPath := filepath.Join(projectDir, ".env")
		require.NoError(t, os.Remove(callsFile))
		require.NoError(t, os.WriteFile(dotenvPath, []byte("WORKON_HOME="+venvsHome+"/missing\n"), 0600))
		assert.Empty(t, pipenvUserPython(projectDir))
		assert.NoFileExists(t, callsFile, "pipenv would create the missing folder .env names")
		t.Setenv("WORKON_HOME", filepath.Join(venvsHome, "missing"))
		require.NoError(t, os.WriteFile(dotenvPath, []byte("WORKON_HOME="+venvsHome+"\n"), 0600))
		assert.Equal(t, managedPython, pipenvUserPython(projectDir), "the folder .env names exists")

		t.Setenv("FAKE_PIPENV_VENV", "")
		assert.Empty(t, pipenvUserPython(projectDir), "pipenv has no venv for the project")

		projectPython := newVenv(t, filepath.Join(projectDir, ".venv"))
		t.Setenv("FAKE_PIPENV_VENV", managedVenv)
		assert.Equal(t, projectPython, pipenvUserPython(projectDir), "the project's .venv comes first")
	})
	t.Run("the environment is restored", func(t *testing.T) {
		projectDir, activeVenv, activePython := setup(t)
		t.Setenv("VIRTUAL_ENV", activeVenv)
		t.Setenv(pipenvPythonEnv, "")
		restore, err := keepPipenvUserPython(projectDir)
		require.NoError(t, err)
		assert.Equal(t, activePython, os.Getenv(pipenvPythonEnv), "it must win over the Pipfile's Python")
		require.NoError(t, restore())
		assert.Empty(t, os.Getenv(pipenvPythonEnv))
	})
	t.Run("PIPENV_PYTHON set by the user is kept", func(t *testing.T) {
		projectDir, activeVenv, _ := setup(t)
		t.Setenv("VIRTUAL_ENV", activeVenv)
		t.Setenv(pipenvPythonEnv, "3.12")
		restore, err := keepPipenvUserPython(projectDir)
		require.NoError(t, err)
		assert.Equal(t, "3.12", os.Getenv(pipenvPythonEnv))
		require.NoError(t, restore())
	})
}

func TestKeepPipenvUserPythonRelativePath(t *testing.T) {
	fullPath := filepath.Join(t.TempDir(), "python")
	for _, testCase := range []struct {
		name, shell, dotenv, dotenvLocation string
		inProject                           bool
		expected                            string
	}{
		{name: "relative path in .env", dotenv: ".venv/bin/python", inProject: true, expected: ".venv/bin/python"},
		{name: "relative path in the shell", shell: ".venv/bin/python", inProject: true, expected: ".venv/bin/python"},
		{name: ".env before the shell", shell: fullPath, dotenv: "../venv/bin/python", inProject: true, expected: "../venv/bin/python"},
		{name: "relative path in another .env file", dotenv: ".venv/bin/python", dotenvLocation: "config/my.env", inProject: true, expected: ".venv/bin/python"},
		{name: "full path in .env before a relative one in the shell", shell: ".venv/bin/python", dotenv: fullPath, expected: fullPath},
		{name: "version", dotenv: "3.12", expected: "3.12"},
		{name: "name", shell: "python3.12", expected: "python3.12"},
		{name: "home", dotenv: "~/venv/bin/python", expected: "~/venv/bin/python"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			projectDir, tempDir := t.TempDir(), t.TempDir()
			for _, name := range []string{"VIRTUAL_ENV", "PIPENV_DONT_LOAD_ENV"} {
				t.Setenv(name, "")
			}
			t.Setenv("WORKON_HOME", filepath.Join(t.TempDir(), "missing"))
			t.Setenv("PIPENV_DOTENV_LOCATION", testCase.dotenvLocation)
			t.Setenv(pipenvPythonEnv, testCase.shell)
			t.Chdir(tempDir)
			if testCase.dotenv != "" {
				location := testCase.dotenvLocation
				if location == "" {
					location = ".env"
				}
				// The scan runs in the temp dir, which has a copy of the project.
				for _, dir := range []string{projectDir, tempDir} {
					require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, location)), 0700))
					require.NoError(t, os.WriteFile(filepath.Join(dir, location), []byte("PIPENV_PYTHON='"+testCase.dotenv+"'\n"), 0600))
				}
			}
			expected := testCase.expected
			if testCase.inProject {
				expected = filepath.Join(projectDir, expected)
			}

			restore, err := keepPipenvUserPython(projectDir)
			require.NoError(t, err)
			environment, err := isolatePipenvEnvironment(os.Environ())
			require.NoError(t, err)
			python := ""
			for _, entry := range environment {
				if value, ok := strings.CutPrefix(entry, pipenvPythonEnv+"="); ok {
					python = value
				}
			}
			assert.Equal(t, expected, python)
			require.NoError(t, restore())
			assert.Equal(t, testCase.shell, os.Getenv(pipenvPythonEnv))
		})
	}
}

func TestPipenvDryRunPipArgs(t *testing.T) {
	t.Setenv("PIPENV_EXTRA_PIP_ARGS", "")
	assert.Equal(t, "--dry-run --no-cache-dir --src=.jfrog-pipenv-src --ignore-installed --report r.json", pipenvDryRunPipArgs("r.json", os.Getenv))
	t.Setenv("PIPENV_EXTRA_PIP_ARGS", "--cache-dir /home/user/cache")
	assert.Equal(t, "--cache-dir /home/user/cache --dry-run --no-cache-dir --src=.jfrog-pipenv-src --ignore-installed --report r.json", pipenvDryRunPipArgs("r.json", os.Getenv),
		"the last one wins, so nothing is cached")
	t.Setenv("PIPENV_EXTRA_PIP_ARGS", "--src /home/user/src")
	assert.Equal(t, "--src /home/user/src --dry-run --no-cache-dir --src=.jfrog-pipenv-src --ignore-installed --report r.json", pipenvDryRunPipArgs("r.json", os.Getenv),
		"the last one wins, so git checkouts stay in the temp dir")
	t.Setenv("PIPENV_EXTRA_PIP_ARGS", "--proxy http://proxy:3128")
	assert.Equal(t, "--proxy http://proxy:3128 --dry-run --no-cache-dir --src=.jfrog-pipenv-src --ignore-installed --report r.json", pipenvDryRunPipArgs("r.json", os.Getenv))
}

func TestPipenvDryRunPipArgsFromDotenv(t *testing.T) {
	for _, testCase := range []struct{ name, shell, dotenv, dontLoadEnv, expected string }{
		{name: "only in .env", dotenv: "--proxy http://dotenv:3128", expected: "--proxy http://dotenv:3128 "},
		{name: ".env before the shell", shell: "--proxy http://shell:3128", dotenv: "--proxy http://dotenv:3128", expected: "--proxy http://dotenv:3128 "},
		{name: ".env turned off", shell: "--proxy http://shell:3128", dotenv: "--proxy http://dotenv:3128", dontLoadEnv: "1", expected: "--proxy http://shell:3128 "},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			stateDir := writeDryRunFakePipenv(t)
			setupPipenvDryRunProject(t, stateDir, true)
			t.Setenv("PIPENV_DOTENV_LOCATION", "")
			t.Setenv("PIPENV_DONT_LOAD_ENV", testCase.dontLoadEnv)
			t.Setenv("PIPENV_EXTRA_PIP_ARGS", testCase.shell)
			require.NoError(t, os.WriteFile(".env", []byte("PIPENV_EXTRA_PIP_ARGS="+testCase.dotenv+"\n"), 0600))

			require.NoError(t, runTestPipenvCuration(t))

			syncs := 0
			for _, call := range pipenvCalls(t, stateDir) {
				if strings.HasPrefix(call, "sync ") {
					syncs++
					assert.Contains(t, call, "--extra-pip-args="+testCase.expected+"--dry-run ")
				}
			}
			assert.Equal(t, 3, syncs)
		})
	}
}

func TestPipenvVenvsHome(t *testing.T) {
	home, err := os.UserHomeDir()
	require.NoError(t, err)
	defaultHome := filepath.Join(home, ".local", "share", "virtualenvs")
	dataHome := filepath.Join("/data", "virtualenvs")
	if runtime.GOOS == "windows" {
		defaultHome = filepath.Join(home, ".virtualenvs")
		dataHome = defaultHome
	}
	t.Setenv("VENVS", "/venvs")
	for _, testCase := range []struct{ workonHome, xdgDataHome, expected string }{
		{expected: defaultHome},
		{xdgDataHome: "/data", expected: dataHome},
		{workonHome: "/venvs", xdgDataHome: "/data", expected: "/venvs"},
		{workonHome: "~/venvs", expected: home + "/venvs"},
		{workonHome: "$VENVS/mine", expected: "/venvs/mine"},
	} {
		t.Setenv("WORKON_HOME", testCase.workonHome)
		t.Setenv("XDG_DATA_HOME", testCase.xdgDataHome)
		assert.Equal(t, testCase.expected, pipenvVenvsHome(os.Getenv), testCase)
	}
}

func TestParsePipenvDotenv(t *testing.T) {
	t.Setenv("FROM_SHELL", "shell")
	t.Setenv("BOTH", "shell")
	unsetEnvForTest(t, "MISSING")
	// The expected values are the ones pipenv itself reads.
	for _, testCase := range []struct {
		name, content string
		expected      map[string]string
	}{
		{"empty", "", map[string]string{}},
		{"hash and dollar", `A=ab#cd$1ef`, map[string]string{"A": "ab#cd$1ef"}},
		{"hash and dollar in quotes", "A=\"ab #cd$1ef\"\nB='ab #cd$1ef'", map[string]string{"A": "ab #cd$1ef", "B": "ab #cd$1ef"}},
		{"comments", "# note\nA=1 # note\n  B=2\t#note\nC= # note\nD=\"x\" # note\nE=#1", map[string]string{"A": "1", "B": "2", "C": "", "D": "x", "E": "#1"}},
		{"spaces", "A = 1 2 \r\nB=\" x \"\r\nC=   \n'D'=4", map[string]string{"A": "1 2", "B": " x ", "C": "", "D": "4"}},
		{"export", "export A=1\nexport=2", map[string]string{"A": "1", "export": "2"}},
		{"several lines", "A=\"1\n2\"\nB=3", map[string]string{"A": "1\n2", "B": "3"}},
		{"escapes", `A=a\nb` + "\n" + `B="a\nb\"\\"` + "\n" + `C='a\nb\''`, map[string]string{"A": `a\nb`, "B": "a\nb\"\\", "C": `a\nb'`}},
		{"variables", "BOTH=dotenv\nA=${FROM_SHELL}-${BOTH}-${MISSING}-${MISSING:-default}-$BOTH", map[string]string{"BOTH": "dotenv", "A": "shell-dotenv--default-$BOTH"}},
		{"last one wins", "A=1\nA=2", map[string]string{"A": "2"}},
		{"invalid lines", "A\nB C=1\nD=\"open\nE='x' y\nF=1", map[string]string{"F": "1"}},
		{"byte order mark", "\ufeffA=1", map[string]string{"A": "1"}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			assert.Equal(t, testCase.expected, parsePipenvDotenv(testCase.content))
		})
	}
}

func TestIsolatePipenvEnvironmentDotenv(t *testing.T) {
	unsetEnvForTest(t, pythonPycachePrefixEnv)
	t.Setenv("PIPENV_DONT_LOAD_ENV", "")
	t.Setenv("PIPENV_DOTENV_LOCATION", "")
	// The .env variables reach pipenv, but can't move its files out of the temp dir.
	t.Chdir(t.TempDir())
	require.NoError(t, os.WriteFile(".env", []byte("GIT_TOKEN=from#dotenv$1\nPIP_TARGET=/home/user/target\nWORKON_HOME=/home/user/.virtualenvs\n"+
		"PIPENV_CACHE_DIR=/home/user/.cache/pipenv\nPIPENV_CUSTOM_VENV_NAME=../../venv\nTMPDIR=/home/user/tmp\nPIPENV_SKIP_LOCK=1\nPIPENV_QUIET=1\nPIPENV_PIPFILE=/home/user/Pipfile\n"), 0600))
	t.Setenv("GIT_TOKEN", "from-shell")
	absWorkDir, err := filepath.Abs(".")
	require.NoError(t, err)

	isolate := func() map[string]string {
		environment, err := pipenvCurationEnvironment(pipfileFile)
		require.NoError(t, err)
		environment, err = isolatePipenvEnvironment(environment)
		require.NoError(t, err)
		values := map[string]string{}
		for _, entry := range environment {
			name, value, _ := strings.Cut(entry, "=")
			values[name] = value
		}
		return values
	}

	values := isolate()
	assert.Equal(t, "from#dotenv$1", values["GIT_TOKEN"], ".env wins over the shell, as in pipenv")
	assert.Equal(t, filepath.Join(absWorkDir, pipfileFile), values["PIPENV_PIPFILE"])
	assert.Equal(t, filepath.Join(absWorkDir, pipenvVenvsDirName), values["WORKON_HOME"])
	assert.Equal(t, filepath.Join(absWorkDir, pipenvCurationCacheDirName), values["PIPENV_CACHE_DIR"])
	assert.Equal(t, filepath.Join(absWorkDir, curationPipTempDirName), values["TMPDIR"])
	assert.NotContains(t, values, "PIP_TARGET")
	assert.NotContains(t, values, "PIPENV_SKIP_LOCK")
	assert.NotContains(t, values, "PIPENV_CUSTOM_VENV_NAME")
	assert.NotContains(t, values, "PIPENV_QUIET")
	assert.NotContains(t, values, pythonPycachePrefixEnv, "only moved when the user set it")

	t.Setenv("PIPENV_DONT_LOAD_ENV", "1")
	assert.Equal(t, "from-shell", isolate()["GIT_TOKEN"], "the user turned .env off")
}

// writeDryRunFakePipenv puts a fake pipenv on PATH. It records its calls in stateDir,
// and takes the results of 'verify', 'lock' and 'sync' from files there.
func writeDryRunFakePipenv(t *testing.T) (stateDir string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake pipenv of the dry-run tests is a shell script")
	}
	stateDir = t.TempDir()
	t.Setenv("FAKE_PIPENV_DIR", stateDir)
	writeFakeExecutable(t, t.TempDir(), "pipenv", `#!/bin/sh
D="$FAKE_PIPENV_DIR"
echo "$*" >> "$D/calls.txt"
case "$1" in
  --version) echo 'pipenv, version 2023.7.4' ;;
  verify)
    [ -f "$D/lock-format-pylock" ] && [ -f pylock.toml ] && exit 0
    exit "$(cat "$D/verify-exit" 2>/dev/null || echo 0)" ;;
  lock)
    cp Pipfile "$D/pipfile-at-lock"
    [ -f "$D/lock-writes-pylock" ] && echo 'lock-version = "1.0"' > pylock.toml
    [ -f "$D/relocked.json" ] && cp "$D/relocked.json" Pipfile.lock && echo 0 > "$D/verify-exit"
    exit 0 ;;
  sync)
    n=$(grep -c '^sync' "$D/calls.txt")
    cp Pipfile.lock "$D/synced-lock-$n.json"
    for f in pylock*.toml; do [ -f "$f" ] && echo "$f" >> "$D/pylock-at-sync.txt"; done
    env > "$D/env-$n.txt"
    [ -f "$D/sync-error" ] && cat "$D/sync-error" && exit 1
    for a in "$@"; do case "$a" in --extra-pip-args=*) report="${a##* --report }" ;; esac; done
    if [ -f "$D/report-$n.json" ]; then cp "$D/report-$n.json" "$report"; fi ;;
esac
`, "")
	return
}

func writeTestReport(t *testing.T, path string, report pypiReport) {
	t.Helper()
	content, err := json.Marshal(report)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, content, 0600))
}

// setupPipenvDryRunProject writes the project and a report for each sync: packages, dev-packages, git and local.
func setupPipenvDryRunProject(t *testing.T, stateDir string, withLock bool) {
	t.Helper()
	t.Setenv("PIPENV_EXTRA_PIP_ARGS", "")
	t.Setenv("PIPENV_DONT_LOAD_ENV", "")
	t.Setenv("PIPENV_DOTENV_LOCATION", "")
	t.Chdir(t.TempDir())
	require.NoError(t, os.WriteFile(pipfileFile, []byte(testPipenvPipfile), 0600))
	if withLock {
		require.NoError(t, os.WriteFile(pipfileLockFile, []byte(testPipenvUserLock), 0600))
	}
	require.NoError(t, os.WriteFile(filepath.Join(stateDir, "relocked.json"), []byte(testPipenvUserLock), 0600))
	requests := testCurationReportInfo("requests", "2.32.3", "requests-2.32.3-py3-none-any.whl")
	writeTestReport(t, filepath.Join(stateDir, "report-1.json"), testPipenvReport(requests))
	writeTestReport(t, filepath.Join(stateDir, "report-2.json"), testPipenvReport(requests, testCurationReportInfo("pytest", "8.3.4", "pytest-8.3.4-py3-none-any.whl")))
	writeTestReport(t, filepath.Join(stateDir, "report-3.json"), testPipenvReport(
		pypiReportInfo{DownloadInfo: pypiDownloadInfo{Url: "git+https://github.com/benjaminp/six.git"}, MetaData: pypiMetaData{Name: "six", Version: "1.16.0"}, Requested: true},
		pypiReportInfo{DownloadInfo: pypiDownloadInfo{Url: "file:///project/mylib", DirInfo: &struct{}{}}, MetaData: pypiMetaData{Name: "mylib", Version: "0.1.0"}, Requested: true},
	))
}

func runTestPipenvCuration(t *testing.T) error {
	t.Helper()
	server := &config.ServerDetails{ArtifactoryUrl: "https://rt.example.com/artifactory/", User: "user", Password: testPipenvPassword}
	return runPipenvInstallFromRemoteRegistry(server, "repo", true)
}

func readStateFile(t *testing.T, stateDir, name string) string {
	t.Helper()
	return readStateFileAt(t, filepath.Join(stateDir, name))
}

// pipenvCalls returns the pipenv calls, without 'pipenv --version'.
func pipenvCalls(t *testing.T, stateDir string) (calls []string) {
	for _, call := range strings.Split(strings.TrimSpace(readStateFile(t, stateDir, "calls.txt")), "\n") {
		if call != "--version" {
			calls = append(calls, call)
		}
	}
	return
}

func TestPipenvCurationDryRunUpToDateLock(t *testing.T) {
	stateDir := writeDryRunFakePipenv(t)
	setupPipenvDryRunProject(t, stateDir, true)
	t.Setenv("VIRTUAL_ENV", "/home/user/venv")
	t.Setenv("PIP_TARGET", "/home/user/target")

	require.NoError(t, runTestPipenvCuration(t))

	assert.Equal(t, []string{
		"verify",
		"sync --categories packages --extra-pip-args=--dry-run --no-cache-dir --src=.jfrog-pipenv-src --ignore-installed --report jfrog-pipenv-report-0-default.json",
		"sync --categories dev-packages --extra-pip-args=--dry-run --no-cache-dir --src=.jfrog-pipenv-src --ignore-installed --report jfrog-pipenv-report-0-develop.json",
		"sync --categories packages --extra-pip-args=--dry-run --no-cache-dir --src=.jfrog-pipenv-src --ignore-installed --report jfrog-pipenv-report-1-default.json",
	}, pipenvCalls(t, stateDir), "an up-to-date lock is not locked again")
	assert.NotContains(t, readStateFile(t, stateDir, "calls.txt"), testPipenvPassword)

	// The temp locks have only the curation source, and no hashes or index names.
	indexLock := readTestLock(t, readStateFile(t, stateDir, "synced-lock-1.json"))
	assert.Equal(t, []any{map[string]any{"name": pipenvCurationSourceName, "url": testPipenvCurationURL, "verify_ssl": true}},
		indexLock.section(pipenvLockMetaKey)["sources"])
	assert.ElementsMatch(t, []string{"requests", "colorama"}, keysOf(indexLock.section("default")))
	assert.NotContains(t, readStateFile(t, stateDir, "synced-lock-1.json"), "hashes")
	assert.NotContains(t, readStateFile(t, stateDir, "synced-lock-1.json"), `"index"`)
	directLock := readTestLock(t, readStateFile(t, stateDir, "synced-lock-3.json"))
	assert.ElementsMatch(t, []string{"six", "mylib"}, keysOf(directLock.section("default")))

	// The user's venv and pip install location aren't passed to pipenv.
	syncEnv := readStateFile(t, stateDir, "env-1.txt")
	assert.Contains(t, syncEnv, "PIPENV_IGNORE_VIRTUALENVS=1")
	assert.Contains(t, syncEnv, "PIPENV_DONT_LOAD_ENV=1")
	assert.Contains(t, syncEnv, "PIP_NO_CACHE_DIR=1")
	assert.NotContains(t, syncEnv, "VIRTUAL_ENV=")
	assert.NotContains(t, syncEnv, "PIP_TARGET=")

	// The merged report has each package once.
	var merged pypiReport
	require.NoError(t, json.Unmarshal([]byte(readStateFileAt(t, pythonReportFile)), &merged))
	var names []string
	for _, info := range merged.Install {
		names = append(names, info.MetaData.Name)
	}
	assert.Equal(t, []string{"requests", "pytest", "six", "mylib"}, names)
	assert.Equal(t, testPipReportEnvironment, merged.Environment)

	_, graph, direct := buildPipDependencyGraphFromReport(&merged, false)
	assert.Len(t, graph, 4)
	assert.ElementsMatch(t, []string{"requests:2.32.3", "pytest:8.3.4", "six:1.16.0", "mylib:0.1.0"}, direct)

	// The user's Pipfile.lock is restored.
	packages, err := readPipfileLockPackages()
	require.NoError(t, err)
	assert.Len(t, packages, 3, "the index packages: requests, colorama and pytest")
}

func readStateFileAt(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path) // #nosec G304 -- test file
	require.NoError(t, err)
	return string(content)
}

func TestPipenvCurationDryRunStaleLock(t *testing.T) {
	stateDir := writeDryRunFakePipenv(t)
	setupPipenvDryRunProject(t, stateDir, true)
	require.NoError(t, os.WriteFile(filepath.Join(stateDir, "verify-exit"), []byte("1"), 0600))
	relocked := strings.ReplaceAll(testPipenvUserLock, "2.32.3", "2.32.4")
	require.NotEqual(t, testPipenvUserLock, relocked)
	require.NoError(t, os.WriteFile(filepath.Join(stateDir, "relocked.json"), []byte(relocked), 0600))
	requests := testCurationReportInfo("requests", "2.32.4", "requests-2.32.4-py3-none-any.whl")
	writeTestReport(t, filepath.Join(stateDir, "report-1.json"), testPipenvReport(requests))
	writeTestReport(t, filepath.Join(stateDir, "report-2.json"), testPipenvReport(requests, testCurationReportInfo("pytest", "8.3.4", "pytest-8.3.4-py3-none-any.whl")))

	require.NoError(t, runTestPipenvCuration(t))

	calls := pipenvCalls(t, stateDir)
	require.GreaterOrEqual(t, len(calls), 2)
	assert.Equal(t, []string{"verify", "lock"}, calls[:2], "a stale lock is verified, then locked again")
	syncedLock := readStateFile(t, stateDir, "synced-lock-1.json")
	assert.Contains(t, syncedLock, "==2.32.4", "the new lock is audited")
	assert.NotContains(t, syncedLock, "==2.32.3", "the old lock isn't audited")
	assert.Contains(t, readStateFileAt(t, pipfileLockFile), "==2.32.4", "the download URLs are found with the new lock")
	assert.Contains(t, readStateFile(t, stateDir, "pipfile-at-lock"), "/api/curation/audit/api/pypi/repo/simple",
		"the lock runs after the Pipfile source points at curation")
	graph, direct, err := getPipenvCurationDependencies()
	require.NoError(t, err)
	assert.Contains(t, graph, "requests:2.32.4")
	assert.NotContains(t, graph, "requests:2.32.3")
	assert.Contains(t, direct, "requests:2.32.4")
}

func TestGetPipenvCurationDependenciesOrder(t *testing.T) {
	t.Chdir(t.TempDir())
	requests := testCurationReportInfo("requests", "2.19.1", "requests-2.19.1-py3-none-any.whl")
	requests.Requested = true
	requests.MetaData.RequiresDist = []string{"urllib3", "ruamel.yaml.clib", "chardet", "ruamel.yaml", "certifi"}
	installed := []pypiReportInfo{requests}
	for _, name := range requests.MetaData.RequiresDist {
		installed = append(installed, testCurationReportInfo(name, "1.0", name+"-1.0-py3-none-any.whl"))
	}
	writeTestReport(t, pythonReportFile, testPipenvReport(installed...))

	graph, direct, err := getPipenvCurationDependencies()
	require.NoError(t, err)
	assert.Equal(t, []string{"requests:2.19.1"}, direct)
	assert.Equal(t, []string{"certifi:1.0", "chardet:1.0", "ruamel.yaml:1.0", "ruamel.yaml.clib:1.0", "urllib3:1.0"}, graph["requests:2.19.1"],
		"sorted by package name, as 'pipenv graph' does")
}

func TestPipenvCurationDryRunReadOnlyLock(t *testing.T) {
	stateDir := writeDryRunFakePipenv(t)
	setupPipenvDryRunProject(t, stateDir, true)
	require.NoError(t, os.Chmod(pipfileLockFile, 0400))

	require.NoError(t, runTestPipenvCuration(t))
	assert.FileExists(t, pythonReportFile)
}

func TestPipenvCurationDryRunNoLock(t *testing.T) {
	stateDir := writeDryRunFakePipenv(t)
	setupPipenvDryRunProject(t, stateDir, false)

	require.NoError(t, runTestPipenvCuration(t))

	calls := pipenvCalls(t, stateDir)
	require.NotEmpty(t, calls)
	assert.Equal(t, "lock", calls[0], "with no lock there is nothing to verify")
	assert.FileExists(t, pythonReportFile)
}

func TestPipenvCurationDryRunHiddenVersionInUpToDateLock(t *testing.T) {
	// The lock isn't resolved again, so 'pipenv sync' is the first to fail on a version that curation hides.
	stateDir := writeDryRunFakePipenv(t)
	setupPipenvDryRunProject(t, stateDir, true)
	require.NoError(t, os.WriteFile(filepath.Join(stateDir, "sync-error"), []byte(
		"ERROR: Could not find a version that satisfies the requirement requests==2.32.3 (from versions: 2.31.0)\n"+
			"ERROR: No matching distribution found for requests==2.32.3\n"), 0600))

	var cvsErr *CvsBlockedError
	require.ErrorAs(t, runTestPipenvCuration(t), &cvsErr)
	require.Len(t, cvsErr.Packages, 1)
	assert.Equal(t, "requests", cvsErr.Packages[0].Name)
	assert.Equal(t, "2.32.3", cvsErr.Packages[0].Version)
	calls := pipenvCalls(t, stateDir)
	require.Len(t, calls, 2)
	assert.Equal(t, "verify", calls[0])
	assert.True(t, strings.HasPrefix(calls[1], "sync "), calls[1])
}

func TestPipenvCurationDryRunNoReportFails(t *testing.T) {
	// pipenv can succeed without writing a report, e.g. on a dropped connection.
	stateDir := writeDryRunFakePipenv(t)
	setupPipenvDryRunProject(t, stateDir, true)
	require.NoError(t, os.Remove(filepath.Join(stateDir, "report-2.json")))

	err := runTestPipenvCuration(t)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "'pipenv sync' ended without a pip report")
	assert.NoFileExists(t, pythonReportFile)
}

func TestPipenvCurationDryRunIgnoresOldReport(t *testing.T) {
	// The project has a file with the report's name, and pipenv doesn't write a new one.
	stateDir := writeDryRunFakePipenv(t)
	setupPipenvDryRunProject(t, stateDir, true)
	require.NoError(t, os.Rename(filepath.Join(stateDir, "report-1.json"), pipenvReportFilePrefix+"-0-default.json"))

	err := runTestPipenvCuration(t)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "'pipenv sync' ended without a pip report")
	assert.NoFileExists(t, pythonReportFile)
}

func TestPipenvCurationDryRunExcludedSection(t *testing.T) {
	const windowsOnlyDev = `{
    "default": {"requests": {"hashes": ["sha256:aaa"], "version": "==2.32.3"}},
    "develop": {"pywin32": {"hashes": ["sha256:bbb"], "markers": "sys_platform == 'win32' and python_version >= '3.8'", "version": "==308"}}
}`
	const windowsOnlyGit = `{
    "default": {"requests": {"hashes": ["sha256:aaa"], "version": "==2.32.3"}},
    "develop": {"six": {"git": "https://github.com/benjaminp/six.git", "markers": "sys_platform == 'win32'", "ref": "65486e4"}}
}`
	const windowsOnlyProject = `{"default": {"pywin32": {"hashes": ["sha256:bbb"], "markers": "sys_platform == 'win32'", "version": "==308"}}, "develop": {}}`
	const oneApplies = `{
    "default": {"requests": {"hashes": ["sha256:aaa"], "version": "==2.32.3"}},
    "develop": {"pywin32": {"hashes": ["sha256:bbb"], "markers": "sys_platform == 'win32'", "version": "==308"}, "pytest": {"hashes": ["sha256:ccc"], "version": "==8.3.4"}}
}`
	testCases := []struct {
		name, lock, venv, sysPlatform string
		expected                      []string
		fails                         bool
	}{
		{name: "dev packages", lock: windowsOnlyDev, venv: ".jfrog/project-abc", sysPlatform: "linux", expected: []string{"requests"}},
		{name: "dev packages, venv in the project", lock: windowsOnlyDev, venv: ".venv", sysPlatform: "linux", expected: []string{"requests"}},
		{name: "git package", lock: windowsOnlyGit, venv: ".jfrog/project-abc", sysPlatform: "linux", expected: []string{"requests"}},
		{name: "all packages", lock: windowsOnlyProject, venv: ".jfrog/project-abc", sysPlatform: "linux"},
		{name: "not excluded here", lock: windowsOnlyDev, venv: ".jfrog/project-abc", sysPlatform: "win32", fails: true},
		{name: "git package not excluded here", lock: windowsOnlyGit, venv: ".jfrog/project-abc", sysPlatform: "win32", fails: true},
		{name: "one package applies", lock: oneApplies, venv: ".jfrog/project-abc", sysPlatform: "linux", fails: true},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			stateDir := writeDryRunFakePipenv(t)
			setupPipenvDryRunProject(t, stateDir, true)
			require.NoError(t, os.WriteFile(pipfileLockFile, []byte(tc.lock), 0600))
			for _, report := range []string{"report-1.json", "report-2.json", "report-3.json"} {
				require.NoError(t, os.Remove(filepath.Join(stateDir, report)))
			}
			if tc.lock != windowsOnlyProject {
				writeTestReport(t, filepath.Join(stateDir, "report-1.json"), testPipenvReport(testCurationReportInfo("requests", "2.32.3", "requests-2.32.3-py3-none-any.whl")))
			}
			binDir := filepath.Join(filepath.FromSlash(tc.venv), "bin")
			require.NoError(t, os.MkdirAll(binDir, 0700))
			writeFakeVenvPython(t, binDir, pypiReport{Environment: map[string]string{"sys_platform": tc.sysPlatform, "python_version": "3.13"}})

			err := runTestPipenvCuration(t)
			if tc.fails {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "'pipenv sync' ended without a pip report")
				return
			}
			require.NoError(t, err)
			report, err := readPipReportIfExists()
			require.NoError(t, err)
			var names []string
			for _, info := range report.Install {
				names = append(names, info.MetaData.Name)
			}
			assert.Equal(t, tc.expected, names)
		})
	}
}

// writeFakeVenvPython writes a Python that prints the given venv report.
func writeFakeVenvPython(t *testing.T, binDir string, report pypiReport) {
	t.Helper()
	content, err := json.Marshal(report)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "python"), []byte("#!/bin/sh\ncat <<'EOF'\n"+string(content)+"\nEOF\n"), 0755))
}

func TestPipenvCurationDryRunPackageAlreadyInVenv(t *testing.T) {
	// pipenv doesn't pass a package to pip if the new venv already has the locked version, e.g. pip.
	const lockWithPip = `{"default": {"pip-tools": {"hashes": ["sha256:aaa"], "version": "==7.5.2"}, "pip": {"hashes": ["sha256:bbb"], "version": "==26.3.1"}}, "develop": {}}`
	const lockOnlyPip = `{"default": {"pip": {"hashes": ["sha256:bbb"], "version": "==26.3.1"}}, "develop": {}}`
	testCases := []struct {
		name, lock, venvPipVersion string
		expected                   []string
		expectedError              string
	}{
		{name: "with other packages", lock: lockWithPip, venvPipVersion: "26.3.1", expected: []string{"pip-tools:7.5.2", "pip:26.3.1"}},
		{name: "only pip", lock: lockOnlyPip, venvPipVersion: "26.3.1", expected: []string{"pip:26.3.1"}},
		{name: "another version", lock: lockWithPip, venvPipVersion: "25.0", expectedError: "locked packages missing from the resolved dependencies: pip"},
		{name: "only pip, another version", lock: lockOnlyPip, venvPipVersion: "25.0", expectedError: "'pipenv sync' ended without a pip report"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			stateDir := writeDryRunFakePipenv(t)
			setupPipenvDryRunProject(t, stateDir, true)
			require.NoError(t, os.WriteFile(pipfileLockFile, []byte(tc.lock), 0600))
			require.NoError(t, os.Remove(filepath.Join(stateDir, "report-1.json")))
			if tc.lock == lockWithPip {
				pipTools := testCurationReportInfo("pip-tools", "7.5.2", "pip_tools-7.5.2-py3-none-any.whl")
				pipTools.MetaData.RequiresDist = []string{"pip>=22.2"}
				pipTools.Requested = true
				writeTestReport(t, filepath.Join(stateDir, "report-1.json"), testPipenvReport(pipTools))
			}
			binDir := filepath.Join(pipenvVenvsDirName, "project-abc", "bin")
			require.NoError(t, os.MkdirAll(binDir, 0700))
			writeFakeVenvPython(t, binDir, testPipenvReport(pypiReportInfo{MetaData: pypiMetaData{Name: "pip", Version: tc.venvPipVersion}}))

			err := runTestPipenvCuration(t)
			if tc.expectedError != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.expectedError)
				return
			}
			require.NoError(t, err)
			graph, direct, err := getPipenvCurationDependencies()
			require.NoError(t, err)
			assert.ElementsMatch(t, tc.expected, maps.Keys(graph))
			assert.Equal(t, tc.expected[:1], direct)
			if tc.lock == lockWithPip {
				assert.Equal(t, []string{"pip:26.3.1"}, graph["pip-tools:7.5.2"], "pip stays under the package that needs it")
			}
		})
	}
}

func TestPipenvVenvReportScript(t *testing.T) {
	// The script gives the same marker keys as pip's report, on a real Python.
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 isn't installed")
	}
	output, err := exec.Command(python, "-I", "-c", pipenvVenvReportScript).Output()
	require.NoError(t, err)
	report := pypiReport{}
	require.NoError(t, json.Unmarshal(output, &report))
	assert.ElementsMatch(t, []string{"implementation_name", "implementation_version", "os_name", "platform_machine", "platform_python_implementation",
		"platform_release", "platform_system", "platform_version", "python_full_version", "python_version", "sys_platform"}, maps.Keys(report.Environment))
	windowsOnly := map[string]any{"markers": "sys_platform == 'win32'"}
	assert.Equal(t, runtime.GOOS != "windows", isPipenvEntryExcluded(windowsOnly, report.Environment))

	// PyPy's own version isn't the Python version it supports.
	for implementationVersion, expected := range map[string]string{"(7, 3, 19, 'final', 0)": "7.3.19", "(3, 13, 0, 'alpha', 2)": "3.13.0a2"} {
		output, err = exec.Command(python, "-I", "-c", "import sys; sys.implementation.version = "+implementationVersion+"\n"+pipenvVenvReportScript).Output() // #nosec G204 -- fixed test values
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(output, &report))
		assert.Equal(t, expected, report.Environment["implementation_version"])
	}
}

func TestPipenvCurationDryRunMissingPackageFails(t *testing.T) {
	stateDir := writeDryRunFakePipenv(t)
	setupPipenvDryRunProject(t, stateDir, true)
	writeTestReport(t, filepath.Join(stateDir, "report-2.json"), testPipenvReport())

	err := runTestPipenvCuration(t)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "locked packages missing from the resolved dependencies: ")
	assert.Contains(t, err.Error(), "pytest")
	assert.NotContains(t, err.Error(), "colorama", "a package its markers exclude here is not missing")
}

func TestPipenvCurationDryRunIgnoresPylock(t *testing.T) {
	// With lock_format = "both", pipenv would use pylock.toml, which skips curation.
	for name, stale := range map[string]bool{"up-to-date lock": false, "stale lock, pylock written again": true} {
		t.Run(name, func(t *testing.T) {
			stateDir := writeDryRunFakePipenv(t)
			setupPipenvDryRunProject(t, stateDir, true)
			for _, pylock := range []string{"pylock.toml", "pylock.dev.toml"} {
				require.NoError(t, os.WriteFile(pylock, []byte("lock-version = \"1.0\"\n"), 0600))
			}
			if stale {
				require.NoError(t, os.WriteFile(filepath.Join(stateDir, "verify-exit"), []byte("1"), 0600))
				require.NoError(t, os.WriteFile(filepath.Join(stateDir, "lock-writes-pylock"), nil, 0600))
			}
			require.NoError(t, runTestPipenvCuration(t))
			assert.NoFileExists(t, filepath.Join(stateDir, "pylock-at-sync.txt"))
			assert.FileExists(t, pythonReportFile)
		})
	}
}

func TestPipenvCurationDryRunPylockOnlyFails(t *testing.T) {
	// With lock_format = "pylock", 'pipenv lock' writes no Pipfile.lock.
	stateDir := writeDryRunFakePipenv(t)
	setupPipenvDryRunProject(t, stateDir, false)
	require.NoError(t, os.Remove(filepath.Join(stateDir, "relocked.json")))
	require.NoError(t, os.WriteFile(filepath.Join(stateDir, "lock-writes-pylock"), nil, 0600))

	err := runTestPipenvCuration(t)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "pipenv: Pipfile.lock is unexpectedly missing after 'pipenv lock' completed successfully")
	assert.Equal(t, []string{"lock"}, pipenvCalls(t, stateDir), "nothing is synced")
}

func TestPipenvCurationDryRunPylockWithOldPipfileLockFails(t *testing.T) {
	// With lock_format = "pylock", an old Pipfile.lock is never updated, so it must not be audited.
	for name, withPylock := range map[string]bool{"no pylock yet": false, "up-to-date pylock": true} {
		t.Run(name, func(t *testing.T) {
			stateDir := writeDryRunFakePipenv(t)
			setupPipenvDryRunProject(t, stateDir, true)
			require.NoError(t, os.Remove(filepath.Join(stateDir, "relocked.json")))
			require.NoError(t, os.WriteFile(filepath.Join(stateDir, "verify-exit"), []byte("1"), 0600))
			for _, flag := range []string{"lock-format-pylock", "lock-writes-pylock"} {
				require.NoError(t, os.WriteFile(filepath.Join(stateDir, flag), nil, 0600))
			}
			if withPylock {
				require.NoError(t, os.WriteFile("pylock.toml", []byte("lock-version = \"1.0\"\n"), 0600))
			}

			err := runTestPipenvCuration(t)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "pipenv: Pipfile.lock is still out of date after 'pipenv lock' completed successfully")
			assert.Equal(t, []string{"verify", "lock", "verify"}, pipenvCalls(t, stateDir), "nothing is synced")
		})
	}
}

func TestParsePipfileLockPackages(t *testing.T) {
	t.Run("default and develop sections both parsed", func(t *testing.T) {
		fixture := []byte(`{
			"_meta": {"hash": {"sha256": "abc"}},
			"default": {
				"urllib3": {
					"version": "==2.0.7",
					"hashes": ["sha256:aaa", "sha256:bbb"]
				},
				"afe": {
					"version": "==2023.7.22",
					"hashes": ["sha256:ccc"]
				}
			},
			"develop": {
				"pytest": {
					"version": "==7.4.0",
					"hashes": ["sha256:ddd"]
				}
			}
		}`)
		got, err := parsePipfileLockPackages(fixture)
		require.NoError(t, err)
		require.Len(t, got, 3)

		byName := map[string]pipfileLockPackage{}
		for _, p := range got {
			byName[p.Name] = p
		}
		require.Contains(t, byName, "urllib3")
		assert.Equal(t, "2.0.7", byName["urllib3"].Version)
		assert.ElementsMatch(t, []string{"sha256:aaa", "sha256:bbb"}, byName["urllib3"].Hashes)

		require.Contains(t, byName, "afe")
		assert.Equal(t, "2023.7.22", byName["afe"].Version)

		require.Contains(t, byName, "pytest")
		assert.Equal(t, "7.4.0", byName["pytest"].Version)
	})

	t.Run("hashless unknown entry fails closed", func(t *testing.T) {
		fixture := []byte(`{
			"default": {
				"somepkg": {"hashes": ["sha256:aaa"]}
			}
		}`)
		_, err := parsePipfileLockPackages(fixture)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "somepkg")
		assert.Contains(t, err.Error(), "unknown provenance")
	})

	t.Run("hashless registry entry fails closed", func(t *testing.T) {
		fixture := []byte(`{"default":{"somepkg":{"version":"==1.2.3","index":"jfrog"}}}`)
		_, err := parsePipfileLockPackages(fixture)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "somepkg")
		assert.Contains(t, err.Error(), "no hashes")
	})

	t.Run("local path and VCS entries are skipped", func(t *testing.T) {
		fixture := []byte(`{
			"default": {
				"localpkg": {"path": ".", "editable": true},
				"gitpkg": {"git": "https://example.com/repo.git", "ref": "abc"}
			}
		}`)
		got, err := parsePipfileLockPackages(fixture)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("direct file entry is rejected", func(t *testing.T) {
		fixture := []byte(`{"default":{"filepkg":{"file":"https://example.com/file.whl","hashes":["sha256:aaa"]}}}`)
		_, err := parsePipfileLockPackages(fixture)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "filepkg")
		assert.Contains(t, err.Error(), "direct-file")
	})

	t.Run("conflicting provenance is rejected", func(t *testing.T) {
		fixture := []byte(`{"default":{"badpkg":{"version":"==1.0","path":".","hashes":["sha256:aaa"]}}}`)
		_, err := parsePipfileLockPackages(fixture)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "badpkg")
		assert.Contains(t, err.Error(), "conflicting provenance")
	})

	t.Run("unknown provenance field is rejected", func(t *testing.T) {
		fixture := []byte(`{"default":{"mystery":{"artifact":"x","version":"==1.0","hashes":["sha256:aaa"]}}}`)
		_, err := parsePipfileLockPackages(fixture)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "mystery")
		assert.Contains(t, err.Error(), "unknown lock fields")
	})

	t.Run("duplicate name+version across sections is deduplicated", func(t *testing.T) {
		fixture := []byte(`{
			"default": {
				"urllib3": {"version": "==2.0.7", "hashes": ["sha256:aaa"]}
			},
			"develop": {
				"urllib3": {"version": "==2.0.7", "hashes": ["sha256:aaa"]}
			}
		}`)
		got, err := parsePipfileLockPackages(fixture)
		require.NoError(t, err)
		assert.Len(t, got, 1)
	})

	t.Run("invalid json returns error", func(t *testing.T) {
		_, err := parsePipfileLockPackages([]byte("not json"))
		require.Error(t, err)
	})

	t.Run("missing dependency sections are rejected", func(t *testing.T) {
		_, err := parsePipfileLockPackages([]byte(`{}`))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no default or develop")
	})
}

func TestPickHrefByHashFragment(t *testing.T) {
	body := []byte(`<html><body>
<a href="../../packages/aa/bb/urllib3-2.0.6-py3-none-any.whl#sha256=old111">urllib3-2.0.6-py3-none-any.whl</a>
<a href="../../packages/cc/dd/urllib3-2.0.7-py3-none-any.whl#sha256=aaa111">urllib3-2.0.7-py3-none-any.whl</a>
</body></html>`)

	t.Run("returns href whose hash fragment matches", func(t *testing.T) {
		wanted := map[string]struct{}{"#sha256=aaa111": {}}
		got := pickHrefByHashFragment(body, wanted)
		assert.Equal(t, "../../packages/cc/dd/urllib3-2.0.7-py3-none-any.whl#sha256=aaa111", got)
	})

	t.Run("returns empty when no hash matches", func(t *testing.T) {
		wanted := map[string]struct{}{"#sha256=nonexistent": {}}
		got := pickHrefByHashFragment(body, wanted)
		assert.Equal(t, "", got)
	})

	t.Run("returns empty for empty body", func(t *testing.T) {
		got := pickHrefByHashFragment(nil, map[string]struct{}{"#sha256=aaa111": {}})
		assert.Equal(t, "", got)
	})
}

// TestBuildPipenvDownloadUrl_HTTP mirrors TestBuildPoetryDownloadUrl_HTTP: it spins
// up a mock Artifactory simple-index endpoint and verifies that
// buildPipenvDownloadUrl resolves the correct absolute URL by matching the
// sha256 hash fragment (Pipfile.lock hashes, not filenames like Poetry).
func TestBuildPipenvDownloadUrl_HTTP(t *testing.T) {
	const repo = "my-pip-repo"
	pkg := pipfileLockPackage{
		Name:    "urllib3",
		Version: "2.0.7",
		Hashes:  []string{"sha256:aaa111"},
	}

	t.Run("200 with matching hash returns absolute URL without fragment", func(t *testing.T) {
		server, serverDetails, _ := coreCommonTests.CreateRtRestsMockServer(t, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/simple/urllib3/") {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html><body>
<a href="../../packages/cc/dd/urllib3-2.0.7-py3-none-any.whl#sha256=aaa111">urllib3-2.0.7-py3-none-any.whl</a>
</body></html>`))
				return
			}
			t.Fatalf("unexpected request to %s", r.URL.Path)
		})
		defer server.Close()
		rtManager, err := rtUtils.CreateServiceManager(serverDetails, 0, 0, false)
		require.NoError(t, err)
		httpDetails := rtManager.GetConfig().GetServiceDetails().CreateHttpClientDetails()

		got, err := buildPipenvDownloadUrl(rtManager, &httpDetails, server.URL, repo, pkg)
		require.NoError(t, err)
		assert.Contains(t, got, "/packages/cc/dd/urllib3-2.0.7-py3-none-any.whl")
		assert.True(t, strings.HasPrefix(got, server.URL), "resolved URL must be absolute against the simple-index base, got %q", got)
		assert.NotContains(t, got, "#", "fragment must be stripped from the returned URL")
	})

	t.Run("non-200 from simple-index surfaces status code", func(t *testing.T) {
		server, serverDetails, _ := coreCommonTests.CreateRtRestsMockServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		})
		defer server.Close()
		rtManager, err := rtUtils.CreateServiceManager(serverDetails, 0, 0, false)
		require.NoError(t, err)
		httpDetails := rtManager.GetConfig().GetServiceDetails().CreateHttpClientDetails()

		_, err = buildPipenvDownloadUrl(rtManager, &httpDetails, server.URL, repo, pkg)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "404")
		assert.Contains(t, err.Error(), "simple-index")
	})

	t.Run("200 with no matching hash returns error", func(t *testing.T) {
		server, serverDetails, _ := coreCommonTests.CreateRtRestsMockServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body>
<a href="../../packages/aa/bb/urllib3-1.0.0-py3-none-any.whl#sha256=different">urllib3-1.0.0-py3-none-any.whl</a>
</body></html>`))
		})
		defer server.Close()
		rtManager, err := rtUtils.CreateServiceManager(serverDetails, 0, 0, false)
		require.NoError(t, err)
		httpDetails := rtManager.GetConfig().GetServiceDetails().CreateHttpClientDetails()

		_, err = buildPipenvDownloadUrl(rtManager, &httpDetails, server.URL, repo, pkg)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no matching href")
	})

	t.Run("uses normalized name in simple-index URL", func(t *testing.T) {
		var seenPath string
		server, serverDetails, _ := coreCommonTests.CreateRtRestsMockServer(t, func(w http.ResponseWriter, r *http.Request) {
			seenPath = r.URL.Path
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<a href="../../packages/aa/Flask_Babel-1.0.tar.gz#sha256=xyz">Flask_Babel-1.0.tar.gz</a>`))
		})
		defer server.Close()
		rtManager, err := rtUtils.CreateServiceManager(serverDetails, 0, 0, false)
		require.NoError(t, err)
		httpDetails := rtManager.GetConfig().GetServiceDetails().CreateHttpClientDetails()

		quirky := pipfileLockPackage{Name: "Flask_Babel", Version: "1.0", Hashes: []string{"sha256:xyz"}}
		_, err = buildPipenvDownloadUrl(rtManager, &httpDetails, server.URL, repo, quirky)
		require.NoError(t, err)
		assert.Contains(t, seenPath, "/simple/flask-babel/", "must use PEP 503 normalized name in the simple-index URL, got %q", seenPath)
	})
}

func TestBuildPipenvDownloadUrlsMapInputValidation(t *testing.T) {
	t.Run("nil server details returns error", func(t *testing.T) {
		_, err := buildPipenvDownloadUrlsMap(nil, "my-pip-repo")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "server details")
	})

	t.Run("empty artifactory URL returns error", func(t *testing.T) {
		_, err := buildPipenvDownloadUrlsMap(&config.ServerDetails{}, "my-pip-repo")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "server details")
	})

	t.Run("empty repository returns error", func(t *testing.T) {
		sd := &config.ServerDetails{ArtifactoryUrl: "https://rt.example.com/artifactory/"}
		_, err := buildPipenvDownloadUrlsMap(sd, "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "repository")
	})
}

// TestBuildPipenvDownloadUrlRejectsCrossHostHref verifies that an absolute href
// in the simple-index response pointing at a different host than the configured
// Artifactory endpoint is rejected, rather than being handed back for an
// authenticated HEAD request against an unintended host.
func TestBuildPipenvDownloadUrlRejectsCrossHostHref(t *testing.T) {
	pkg := pipfileLockPackage{
		Name:    "urllib3",
		Version: "2.0.7",
		Hashes:  []string{"sha256:aaa111"},
	}
	server, serverDetails, _ := coreCommonTests.CreateRtRestsMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<a href="https://evil.example.com/packages/urllib3-2.0.7.whl#sha256=aaa111">urllib3-2.0.7.whl</a>`))
	})
	defer server.Close()
	rtManager, err := rtUtils.CreateServiceManager(serverDetails, 0, 0, false)
	require.NoError(t, err)
	httpDetails := rtManager.GetConfig().GetServiceDetails().CreateHttpClientDetails()

	_, err = buildPipenvDownloadUrl(rtManager, &httpDetails, server.URL, "my-pip-repo", pkg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "escapes the configured Artifactory endpoint")
}

func TestBuildPipenvDownloadUrlRejectsOutsideRepository(t *testing.T) {
	pkg := pipfileLockPackage{Name: "urllib3", Version: "2.0.7", Hashes: []string{"sha256:aaa111"}}
	server, serverDetails, _ := coreCommonTests.CreateRtRestsMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<a href="/api/storage/private.whl#sha256=aaa111">private.whl</a>`))
	})
	defer server.Close()
	rtManager, err := rtUtils.CreateServiceManager(serverDetails, 0, 0, false)
	require.NoError(t, err)
	httpDetails := rtManager.GetConfig().GetServiceDetails().CreateHttpClientDetails()

	_, err = buildPipenvDownloadUrl(rtManager, &httpDetails, server.URL, "my-pip-repo", pkg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "escapes the configured Artifactory endpoint")
}

func TestBuildPipenvDownloadUrlRejectsUnsafeRedirect(t *testing.T) {
	pkg := pipfileLockPackage{Name: "urllib3", Version: "2.0.7", Hashes: []string{"sha256:aaa111"}}
	var requests atomic.Int32
	server, serverDetails, _ := coreCommonTests.CreateRtRestsMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Redirect(w, r, "/api/system/configuration", http.StatusFound)
	})
	defer server.Close()
	rtManager, err := rtUtils.CreateServiceManager(serverDetails, 0, 0, false)
	require.NoError(t, err)
	httpDetails := rtManager.GetConfig().GetServiceDetails().CreateHttpClientDetails()

	_, err = buildPipenvDownloadUrl(rtManager, &httpDetails, server.URL, "my-pip-repo", pkg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsafe redirect")
	assert.Equal(t, int32(1), requests.Load())
}

func TestRewriteCurationSourceInPipfile(t *testing.T) {
	writeTemp := func(t *testing.T, content string) string {
		dir := t.TempDir()
		p := filepath.Join(dir, "Pipfile")
		require.NoError(t, os.WriteFile(p, []byte(content), 0644))
		return p
	}
	readBack := func(t *testing.T, path string) string {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		return string(data)
	}

	t.Run("double-quoted source is rewritten and comments/formatting preserved", func(t *testing.T) {
		content := "[[source]]\n" +
			"# our internal mirror\n" +
			"url = \"https://acme.jfrog.io/artifactory/api/pypi/curation-repo/simple\"\n" +
			"verify_ssl = true\n" +
			"name = \"jfrog\"\n"
		p := writeTemp(t, content)

		found, err := rewriteCurationSourceInPipfile(p, "curation-repo", "https://acme.jfrog.io/artifactory/api/curation/audit/curation-repo/simple")
		require.NoError(t, err)
		assert.True(t, found)

		updated := readBack(t, p)
		assert.Contains(t, updated, `url = "https://acme.jfrog.io/artifactory/api/curation/audit/curation-repo/simple"`)
		assert.Contains(t, updated, "# our internal mirror", "comments must be preserved")
		assert.Contains(t, updated, "verify_ssl = true", "unrelated keys must be preserved")
		assert.Contains(t, updated, `name = "jfrog"`, "unrelated keys must be preserved")
	})

	t.Run("single-quoted source is rewritten", func(t *testing.T) {
		content := "[[source]]\n" +
			"url = 'https://acme.jfrog.io/artifactory/api/pypi/curation-repo/simple'\n" +
			"name = 'jfrog'\n"
		p := writeTemp(t, content)

		found, err := rewriteCurationSourceInPipfile(p, "curation-repo", "https://acme.jfrog.io/artifactory/api/curation/audit/curation-repo/simple")
		require.NoError(t, err)
		assert.True(t, found)
		assert.Contains(t, readBack(t, p), "https://acme.jfrog.io/artifactory/api/curation/audit/curation-repo/simple")
	})

	t.Run("only effective source is rewritten", func(t *testing.T) {
		content := "[[source]]\n" +
			"url = \"https://pypi.org/simple\"\n" +
			"name = \"pypi\"\n\n" +
			"[[source]]\n" +
			"url = \"https://bad-user-only@packages.example.com/simple\"\n" +
			"name = \"unused\"\n\n" +
			"[packages]\n" +
			"requests = \"*\"\n"
		p := writeTemp(t, content)

		found, err := rewriteCurationSourceInPipfile(p, "curation-repo", "https://acme.jfrog.io/artifactory/api/curation/audit/curation-repo/simple")
		require.NoError(t, err)
		assert.True(t, found)

		updated := readBack(t, p)
		assert.Equal(t, 1, strings.Count(updated, `url = "https://acme.jfrog.io/artifactory/api/curation/audit/curation-repo/simple"`))
		assert.NotContains(t, updated, "https://pypi.org/simple")
		assert.Contains(t, updated, "https://bad-user-only@packages.example.com/simple")
		assert.Contains(t, updated, `requests = "*"`, "sections after the source blocks must be preserved")
	})

	t.Run("external effective source is rejected", func(t *testing.T) {
		content := "[[source]]\nurl = \"https://packages.example.com/simple\"\nname = \"external\"\n"
		p := writeTemp(t, content)

		found, err := rewriteCurationSourceInPipfile(p, "curation-repo", "https://acme.jfrog.io/artifactory/api/curation/audit/curation-repo/simple")
		require.Error(t, err)
		assert.False(t, found)
		assert.Equal(t, content, readBack(t, p))
	})

	t.Run("missing source gets a private default", func(t *testing.T) {
		p := writeTemp(t, "[packages]\nrequests = \"*\"\n")
		found, err := rewriteCurationSourceInPipfile(p, "curation-repo", "https://user:token@acme.jfrog.io/artifactory/api/curation/audit/api/pypi/curation-repo/simple")
		require.NoError(t, err)
		assert.True(t, found)
		assert.Contains(t, readBack(t, p), `name = "jfrog-curation"`)
		info, err := os.Stat(p)
		require.NoError(t, err)
		if runtime.GOOS != "windows" {
			// Windows/NTFS has no owner-only permission bits to assert on; os.Chmod
			// there only toggles the read-only attribute, so Perm() always reports 0666.
			assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
		}
	})

	t.Run("inline source array fails closed", func(t *testing.T) {
		content := "source = [{name = \"jfrog\", url = \"https://acme.jfrog.io/artifactory/api/pypi/curation-repo/simple\", verify_ssl = true}]\n\n" +
			"[packages]\nrequests = \"*\"\n"
		p := writeTemp(t, content)

		found, err := rewriteCurationSourceInPipfile(p, "curation-repo", "https://acme.jfrog.io/artifactory/api/curation/audit/curation-repo/simple")
		require.Error(t, err)
		assert.False(t, found)
		assert.Contains(t, err.Error(), "could not map")
		assert.Equal(t, content, readBack(t, p))
	})

	t.Run("missing file returns found=false, no error", func(t *testing.T) {
		found, err := rewriteCurationSourceInPipfile(filepath.Join(t.TempDir(), "Pipfile"), "curation-repo", "https://acme.jfrog.io/artifactory/api/curation/audit/curation-repo/simple")
		require.NoError(t, err)
		assert.False(t, found)
	})
}

// TestParsePipfileArtifactorySourceEnvVarExpansion verifies that $VAR/${VAR}
// credentials embedded in a Pipfile [[source]] url — a pattern Pipenv itself
// supports and expands at runtime — are resolved from the environment.
func TestParsePipfileArtifactorySourceEnvVarExpansion(t *testing.T) {
	t.Setenv("PIPFILE_TEST_USER", "myuser")
	t.Setenv("PIPFILE_TEST_PASS", "mytoken")

	dir := t.TempDir()
	pipfilePath := filepath.Join(dir, "Pipfile")
	content := "[[source]]\n" +
		"url = \"https://$PIPFILE_TEST_USER:${PIPFILE_TEST_PASS}@myartifactory.jfrog.io/artifactory/api/pypi/my-pip-repo/simple\"\n" +
		"name = \"jfrog\"\n"
	require.NoError(t, os.WriteFile(pipfilePath, []byte(content), 0644))

	sd, repo, err := ParsePipfileArtifactorySource(pipfilePath)
	require.NoError(t, err)
	assert.Equal(t, "my-pip-repo", repo)
	require.NotNil(t, sd)
	assert.Equal(t, "myuser", sd.User)
	assert.Equal(t, "mytoken", sd.Password)
}

// snapshotDir returns relative path -> content for every file under dir ("" content for directories),
// used to prove a directory was not modified.
func snapshotDir(t *testing.T, dir string) map[string]string {
	t.Helper()
	snapshot := map[string]string{}
	require.NoError(t, filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		require.NoError(t, err)
		rel, relErr := filepath.Rel(dir, path)
		require.NoError(t, relErr)
		if entry.IsDir() {
			snapshot[rel+"/"] = ""
			return nil
		}
		content, readErr := os.ReadFile(path) // #nosec G122 -- test helper walking a t.TempDir() it created, no attacker-controlled paths
		require.NoError(t, readErr)
		snapshot[rel] = string(content)
		return nil
	}))
	return snapshot
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
}

// createFakeUserPoetryCache builds a user cache with every directory a real Poetry cache has.
func createFakeUserPoetryCache(t *testing.T) string {
	t.Helper()
	userCache := t.TempDir()
	writeTestFile(t, filepath.Join(userCache, "cache", "repositories", "pypi-test", "release-info"), "release-info-content")
	writeTestFile(t, filepath.Join(userCache, "cache", "repositories", "pypi-test", "release-info-2"), "release-info-content-2")
	writeTestFile(t, filepath.Join(userCache, "cache", "repositories", "pypi-test", "_http", "a", "b", "wheel"), "wheel-bytes")
	writeTestFile(t, filepath.Join(userCache, "cache", "repositories", "pypi-test", "_http_", "c", "d", "wheel"), "wheel-bytes")
	writeTestFile(t, filepath.Join(userCache, "artifacts", "05", "59", "setuptools.whl"), "artifact-bytes")
	writeTestFile(t, filepath.Join(userCache, "virtualenvs", "proj-py3.12", "pyvenv.cfg"), "venv")
	return userCache
}

func TestParsePoetryCacheDir(t *testing.T) {
	absolute := filepath.Join(string(filepath.Separator), "Users", "me", "Library", "Caches", "pypoetry")
	if runtime.GOOS == "windows" {
		absolute = `C:\Users\me\AppData\Local\pypoetry\Cache`
	}
	testCases := []struct {
		name     string
		output   string
		expected string
	}{
		{name: "plain path", output: absolute + "\n", expected: absolute},
		{name: "no trailing newline", output: absolute, expected: absolute},
		{name: "surrounding whitespace", output: "  " + absolute + "  \r\n", expected: absolute},
		{
			name: "deprecation notices before the value (Poetry 1.2.x)",
			output: "Configuration file exists at /Users/me/Library/Application Support/pypoetry, reusing this directory.\n\n" +
				"Consider moving configuration to /Users/me/Library/Preferences/pypoetry, as support for the legacy directory will be removed.\n" +
				absolute + "\n",
			expected: absolute,
		},
		{name: "empty output", output: "", expected: ""},
		{name: "blank lines only", output: "\n  \n", expected: ""},
		{name: "relative path is rejected", output: "relative/cache\n", expected: ""},
		{name: "value must be the last line", output: absolute + "\nsome trailing text\n", expected: ""},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			assert.Equal(t, testCase.expected, parsePoetryCacheDir(testCase.output))
		})
	}
}

func TestParsePoetryCacheDirExpandsTilde(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	assert.Equal(t, filepath.Join(home, ".cache", "poetry"), parsePoetryCacheDir("~/.cache/poetry\n"))
	assert.Equal(t, home, parsePoetryCacheDir("~\n"))
	if runtime.GOOS == "windows" {
		assert.Equal(t, filepath.Join(home, "cache"), parsePoetryCacheDir(`~\cache`+"\n"))
	}
	assert.Equal(t, "", parsePoetryCacheDir("~other/cache\n"), "only the current user's ~ is expanded")
}

func TestPoetryHttpBasicEnv(t *testing.T) {
	assert.Equal(t,
		map[string]string{"POETRY_HTTP_BASIC_PYPI_CURATION_USERNAME": "user", "POETRY_HTTP_BASIC_PYPI_CURATION_PASSWORD": "p@ss=word"},
		poetryHttpBasicEnv("pypi-curation", "user", "p@ss=word"))
	assert.Equal(t,
		map[string]string{"POETRY_HTTP_BASIC_MY.REPO_1_USERNAME": "u", "POETRY_HTTP_BASIC_MY.REPO_1_PASSWORD": "p"},
		poetryHttpBasicEnv("my.repo-1", "u", "p"), "only dashes are replaced, as Poetry does")
}

func TestIsSubPath(t *testing.T) {
	sep := string(filepath.Separator)
	parent := sep + filepath.Join("a", "b")
	assert.True(t, isSubPath(parent, parent))
	assert.True(t, isSubPath(parent, filepath.Join(parent, "c", "d")))
	assert.False(t, isSubPath(parent, sep+filepath.Join("a", "bc")), "a sibling sharing the name prefix is not a sub path")
	assert.False(t, isSubPath(parent, sep+"a"))
	assert.False(t, isSubPath(parent, sep+filepath.Join("x", "y")))
}

func TestSetEnvWithRestore(t *testing.T) {
	const existing, missing = "JF_TEST_EXISTING_ENV", "JF_TEST_MISSING_ENV"
	t.Setenv(existing, "original")
	unsetEnvForTest(t, missing)

	restore, err := setEnvWithRestore(map[string]string{existing: "changed", missing: "added"})
	require.NoError(t, err)
	assert.Equal(t, "changed", os.Getenv(existing))
	assert.Equal(t, "added", os.Getenv(missing))

	require.NoError(t, restore())
	assert.Equal(t, "original", os.Getenv(existing), "an existing variable must get its original value back")
	_, found := os.LookupEnv(missing)
	assert.False(t, found, "a variable that did not exist must be removed again")
}

func TestSeedPoetryCacheCopiesReusableDirsOnly(t *testing.T) {
	userCache := createFakeUserPoetryCache(t)
	before := snapshotDir(t, userCache)
	isolated := t.TempDir()

	seedPoetryCache(userCache, isolated)

	assert.FileExists(t, filepath.Join(isolated, "cache", "repositories", "pypi-test", "release-info"))
	assert.FileExists(t, filepath.Join(isolated, "cache", "repositories", "pypi-test", "release-info-2"))
	assert.NoDirExists(t, filepath.Join(isolated, "cache", "repositories", "pypi-test", "_http"), "the HTTP cache is keyed by URL and never matches")
	assert.NoDirExists(t, filepath.Join(isolated, "cache", "repositories", "pypi-test", "_http_"), "the Poetry 2.4 HTTP cache is skipped too")
	assert.NoDirExists(t, filepath.Join(isolated, "artifacts"), "artifacts is keyed by URL and never matches, so it is not copied")
	content, err := os.ReadFile(filepath.Join(isolated, "cache", "repositories", "pypi-test", "release-info"))
	require.NoError(t, err)
	assert.Equal(t, "release-info-content", string(content))
	assert.NoDirExists(t, filepath.Join(isolated, "virtualenvs"), "virtualenvs must never be copied")

	assert.Equal(t, before, snapshotDir(t, userCache), "the user's cache must not be modified by seeding")
}

func TestSeedPoetryCacheMissingSubDirs(t *testing.T) {
	// A user cache without an 'artifacts' directory (Poetry 1.2 and 1.4 never create it).
	userCache := t.TempDir()
	writeTestFile(t, filepath.Join(userCache, "cache", "repositories", "pypi-test", "release-info"), "x")
	isolated := t.TempDir()

	seedPoetryCache(userCache, isolated)

	assert.FileExists(t, filepath.Join(isolated, "cache", "repositories", "pypi-test", "release-info"))
	assert.NoDirExists(t, filepath.Join(isolated, "artifacts"))
}

func TestSeedPoetryCacheNoUserCache(t *testing.T) {
	isolated := t.TempDir()
	seedPoetryCache("", isolated)
	seedPoetryCache(filepath.Join(t.TempDir(), "does-not-exist"), isolated)
	entries, err := os.ReadDir(isolated)
	require.NoError(t, err)
	assert.Empty(t, entries, "nothing is copied when the user has no cache")
}

func TestSeedPoetryCacheSkippedWhenTooLarge(t *testing.T) {
	userCache := createFakeUserPoetryCache(t)
	isolated := t.TempDir()
	previousLimit := poetryCacheSeedMaxBytes
	poetryCacheSeedMaxBytes = 5
	t.Cleanup(func() { poetryCacheSeedMaxBytes = previousLimit })

	seedPoetryCache(userCache, isolated)

	entries, err := os.ReadDir(isolated)
	require.NoError(t, err)
	assert.Empty(t, entries, "a cache above the size limit must not be copied")
}

func TestSeedPoetryCacheSkippedWhenTooManyFiles(t *testing.T) {
	userCache := createFakeUserPoetryCache(t) // 2 files that are copied (the HTTP caches are not counted)
	isolated := t.TempDir()
	previousLimit := poetryCacheSeedMaxFiles
	poetryCacheSeedMaxFiles = 1
	t.Cleanup(func() { poetryCacheSeedMaxFiles = previousLimit })

	seedPoetryCache(userCache, isolated)

	entries, err := os.ReadDir(isolated)
	require.NoError(t, err)
	assert.Empty(t, entries, "a cache with more files than the limit must not be copied")
}

func TestSeedPoetryCacheCopiesWhenFileCountIsExactlyTheLimit(t *testing.T) {
	userCache := createFakeUserPoetryCache(t) // 2 files that are copied (the HTTP caches are not counted)
	isolated := t.TempDir()
	previousLimit := poetryCacheSeedMaxFiles
	poetryCacheSeedMaxFiles = 2
	t.Cleanup(func() { poetryCacheSeedMaxFiles = previousLimit })

	seedPoetryCache(userCache, isolated)

	assert.FileExists(t, filepath.Join(isolated, "cache", "repositories", "pypi-test", "release-info"))
}

func TestSeedPoetryCacheDoesNotCountArtifactsTowardTheLimits(t *testing.T) {
	userCache := createFakeUserPoetryCache(t) // 2 files in cache/repositories
	for i := 0; i < 5; i++ {                  // many large-ish files in artifacts, which is never copied
		writeTestFile(t, filepath.Join(userCache, "artifacts", "x", fmt.Sprintf("wheel-%d.whl", i)), strings.Repeat("a", 1000))
	}
	isolated := t.TempDir()
	previousFiles, previousBytes := poetryCacheSeedMaxFiles, poetryCacheSeedMaxBytes
	poetryCacheSeedMaxFiles, poetryCacheSeedMaxBytes = 2, 1000
	t.Cleanup(func() { poetryCacheSeedMaxFiles, poetryCacheSeedMaxBytes = previousFiles, previousBytes })

	seedPoetryCache(userCache, isolated)

	assert.FileExists(t, filepath.Join(isolated, "cache", "repositories", "pypi-test", "release-info"), "artifacts must not push the cache over the limits")
	assert.NoDirExists(t, filepath.Join(isolated, "artifacts"))
}

func TestSeedPoetryCacheOverlappingDirs(t *testing.T) {
	userCache := createFakeUserPoetryCache(t)
	before := snapshotDir(t, userCache)

	seedPoetryCache(userCache, userCache)
	seedPoetryCache(userCache, filepath.Join(userCache, "nested-isolated"))

	assert.Equal(t, before, snapshotDir(t, userCache), "overlapping source and destination must be a no-op")
}

func TestDirStatsSkipsHttpCacheDirs(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "src", "release-info"), "123")
	writeTestFile(t, filepath.Join(dir, "src", "_http", "a", "big"), strings.Repeat("x", 1000))
	writeTestFile(t, filepath.Join(dir, "src", "_http_", "a", "big"), strings.Repeat("x", 1000))
	size, files, err := dirStats(dir)
	require.NoError(t, err)
	assert.Equal(t, int64(3), size, "the HTTP caches are not copied, so they must not count toward the limits")
	assert.Equal(t, 1, files)
}

func TestDirStats(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "a"), "12345")
	writeTestFile(t, filepath.Join(dir, "sub", "b"), "678")
	size, files, err := dirStats(dir)
	require.NoError(t, err)
	assert.Equal(t, int64(8), size)
	assert.Equal(t, 2, files)
}

// fakePoetryForCache writes a fake `poetry` that reports userCacheDir for `config cache-dir`, and on `lock` writes a
// file into the cache directory Poetry was told to use and records the cache related environment it ran with.
func fakePoetryForCache(t *testing.T, userCacheDir, recordFile string, failCacheDirQuery bool) {
	t.Helper()
	configBranch := `echo "` + userCacheDir + `"`
	configBranchBat := `echo ` + userCacheDir
	if failCacheDirQuery {
		configBranch = `echo "boom" >&2; exit 2`
		configBranchBat = "echo boom 1>&2\nexit /b 2"
	}
	writeFakeExecutable(t, t.TempDir(), "poetry",
		`#!/bin/sh
case "$1" in
  --version) echo "Poetry (version 1.8.0)" ;;
  config) `+configBranch+` ;;
  lock)
    mkdir -p "$POETRY_CACHE_DIR/cache/repositories" || exit 3
    echo "written-by-lock" > "$POETRY_CACHE_DIR/cache/repositories/written.txt" || exit 3
    echo "$POETRY_CACHE_DIR" > "`+recordFile+`"
    echo "$POETRY_VIRTUALENVS_PATH" >> "`+recordFile+`"
    echo "$VIRTUALENV_OVERRIDE_APP_DATA" >> "`+recordFile+`"
    if [ -f "$POETRY_CACHE_DIR/cache/repositories/pypi-test/release-info" ]; then echo "seeded" >> "`+recordFile+`"; fi
    ;;
  install) ;;
  *) echo "unexpected call: $*" >&2; exit 2 ;;
esac
`,
		`@echo off
if "%1"=="--version" goto :ver
if "%1"=="config" goto :cfg
if "%1"=="lock" goto :lck
if "%1"=="install" exit /b 0
echo unexpected call: %* 1>&2
exit /b 2
:ver
echo Poetry (version 1.8.0)
exit /b 0
:cfg
`+configBranchBat+`
exit /b 0
:lck
mkdir "%POETRY_CACHE_DIR%\cache\repositories" 2>nul
echo written-by-lock> "%POETRY_CACHE_DIR%\cache\repositories\written.txt"
echo %POETRY_CACHE_DIR%> "`+recordFile+`"
echo %POETRY_VIRTUALENVS_PATH%>> "`+recordFile+`"
echo %VIRTUALENV_OVERRIDE_APP_DATA%>> "`+recordFile+`"
if exist "%POETRY_CACHE_DIR%\cache\repositories\pypi-test\release-info" echo seeded>> "`+recordFile+`"
exit /b 0
`,
	)
}

func TestInstallPoetryDepsIsolatesPoetryCache(t *testing.T) {
	userCache := createFakeUserPoetryCache(t)
	userCacheBefore := snapshotDir(t, userCache)
	recordFile := filepath.Join(t.TempDir(), "record.txt")
	fakePoetryForCache(t, userCache, recordFile, false)

	t.Setenv(poetryCacheDirEnv, "user-cache-from-env")
	t.Setenv(poetryVirtualenvsPathEnv, "user-venvs-from-env")

	workingDir := t.TempDir()
	t.Chdir(workingDir)

	_, restoreEnv, err := installPoetryDeps(technologies.BuildInfoBomGeneratorParams{IsCurationCmd: true})
	require.NoError(t, err)
	require.NotNil(t, restoreEnv)

	recorded, readErr := os.ReadFile(recordFile)
	require.NoError(t, readErr)
	lines := strings.Fields(string(recorded))
	require.GreaterOrEqual(t, len(lines), 2, "the fake lock must record its environment")
	isolatedCache := lines[0]
	expectedIsolated, evalErr := filepath.EvalSymlinks(filepath.Join(workingDir, isolatedPoetryCacheDirName))
	require.NoError(t, evalErr)
	resolvedIsolated, evalErr := filepath.EvalSymlinks(isolatedCache)
	require.NoError(t, evalErr)
	assert.Equal(t, expectedIsolated, resolvedIsolated, "poetry lock must run with the isolated cache inside the working directory")
	assert.Equal(t, filepath.Join(isolatedCache, "virtualenvs"), lines[1], "virtualenvs must be isolated as well")
	assert.Equal(t, filepath.Join(isolatedCache, virtualenvAppDataDirName), lines[2], "virtualenv's own cache must be isolated as well")
	assert.Contains(t, lines, "seeded", "the isolated cache must be seeded from the user's cache")

	assert.FileExists(t, filepath.Join(isolatedCache, "cache", "repositories", "written.txt"))
	assert.Equal(t, userCacheBefore, snapshotDir(t, userCache), "the user's Poetry cache must not be modified")

	require.NoError(t, restoreEnv())
	_, appDataSet := os.LookupEnv(virtualenvAppDataEnv)
	assert.False(t, appDataSet, "the virtualenv app-data variable must be removed again")
	assert.Equal(t, "user-cache-from-env", os.Getenv(poetryCacheDirEnv))
	assert.Equal(t, "user-venvs-from-env", os.Getenv(poetryVirtualenvsPathEnv))
	assert.NoDirExists(t, isolatedCache)
	assert.Equal(t, userCacheBefore, snapshotDir(t, userCache))
}

func TestInstallPoetryDepsIsolatesPoetryCacheWhenUserCacheUnknown(t *testing.T) {
	recordFile := filepath.Join(t.TempDir(), "record.txt")
	fakePoetryForCache(t, "", recordFile, true)
	unsetEnvForTest(t, poetryCacheDirEnv)
	unsetEnvForTest(t, poetryVirtualenvsPathEnv)
	workingDir := t.TempDir()
	t.Chdir(workingDir)

	_, restoreEnv, err := installPoetryDeps(technologies.BuildInfoBomGeneratorParams{IsCurationCmd: true})
	require.NoError(t, err)

	recorded, readErr := os.ReadFile(recordFile)
	require.NoError(t, readErr)
	assert.NotContains(t, string(recorded), "seeded")
	assert.Contains(t, string(recorded), isolatedPoetryCacheDirName, "lock must still run with the isolated cache")

	require.NoError(t, restoreEnv())
	_, found := os.LookupEnv(poetryCacheDirEnv)
	assert.False(t, found, "POETRY_CACHE_DIR must be removed again when it was not set before")
	_, found = os.LookupEnv(poetryVirtualenvsPathEnv)
	assert.False(t, found)
	assert.NoDirExists(t, filepath.Join(workingDir, isolatedPoetryCacheDirName))
}

func TestInstallPoetryDepsNonCurationDoesNotIsolateCache(t *testing.T) {
	recordFile := filepath.Join(t.TempDir(), "record.txt")
	fakePoetryForCache(t, t.TempDir(), recordFile, false)
	unsetEnvForTest(t, poetryCacheDirEnv)
	t.Chdir(t.TempDir())

	_, restoreEnv, err := installPoetryDeps(technologies.BuildInfoBomGeneratorParams{IsCurationCmd: false})
	require.NoError(t, err)
	require.NotNil(t, restoreEnv)
	_, found := os.LookupEnv(poetryCacheDirEnv)
	assert.False(t, found, "the non-curation flow must keep using the user's regular Poetry cache")
	assert.NoDirExists(t, filepath.Join(".", isolatedPoetryCacheDirName))
}

// unsetEnvForTest removes an environment variable for the duration of the test. The original value (or its absence)
// is restored automatically when the test ends, so tests never leak environment changes into each other.
func unsetEnvForTest(t *testing.T, name string) {
	t.Helper()
	t.Setenv(name, "") // registers the cleanup that restores the original state
	require.NoError(t, os.Unsetenv(name))
}

// fakePoetryWithLock installs a fake `poetry` that reports userCacheDir for `config cache-dir` and runs the given
// snippets for `lock` (one for sh, one for the Windows batch variant).
func fakePoetryWithLock(t *testing.T, userCacheDir, lockSh, lockBat string) {
	t.Helper()
	writeFakeExecutable(t, t.TempDir(), "poetry",
		"#!/bin/sh\ncase \"$1\" in\n  --version) echo \"Poetry (version 1.8.0)\" ;;\n  config) echo \""+userCacheDir+"\" ;;\n  lock) "+lockSh+" ;;\n  *) echo \"unexpected call: $*\" >&2; exit 2 ;;\nesac\n",
		"@echo off\nif \"%1\"==\"--version\" goto :ver\nif \"%1\"==\"config\" goto :cfg\nif \"%1\"==\"lock\" goto :lck\necho unexpected call: %* 1>&2\nexit /b 2\n:ver\necho Poetry (version 1.8.0)\nexit /b 0\n:cfg\necho "+userCacheDir+"\nexit /b 0\n:lck\n"+lockBat+"\nexit /b 0\n",
	)
}

// fakePoetryRecordingEnv is a fake `poetry` whose `lock` succeeds and records the cache related environment it ran with.
func fakePoetryRecordingEnv(t *testing.T, userCacheDir, recordFile string) {
	t.Helper()
	fakePoetryWithLock(t, userCacheDir,
		`echo "cache=$POETRY_CACHE_DIR" > "`+recordFile+`"; echo "venvs=$POETRY_VIRTUALENVS_PATH" >> "`+recordFile+`"`,
		"echo cache=%POETRY_CACHE_DIR%> \""+recordFile+"\"\necho venvs=%POETRY_VIRTUALENVS_PATH%>> \""+recordFile+"\"",
	)
}

// recordedCacheEnv reads the "cache=" and "venvs=" values written by fakePoetryRecordingEnv.
func recordedCacheEnv(t *testing.T, recordFile string) (cache, venvs string) {
	t.Helper()
	content, err := os.ReadFile(recordFile)
	require.NoError(t, err)
	for _, line := range strings.Split(strings.ReplaceAll(string(content), "\r", ""), "\n") {
		switch {
		case strings.HasPrefix(line, "cache="):
			cache = strings.TrimSpace(strings.TrimPrefix(line, "cache="))
		case strings.HasPrefix(line, "venvs="):
			venvs = strings.TrimSpace(strings.TrimPrefix(line, "venvs="))
		}
	}
	return
}

// listNoFollow lists every path under dir without following symlinks (safe for symlink loops).
func listNoFollow(t *testing.T, dir string) []string {
	t.Helper()
	var paths []string
	require.NoError(t, filepath.WalkDir(dir, func(path string, _ fs.DirEntry, err error) error {
		require.NoError(t, err)
		rel, relErr := filepath.Rel(dir, path)
		require.NoError(t, relErr)
		paths = append(paths, rel)
		return nil
	}))
	return paths
}

func TestInstallPoetryDepsLockFailureRestoresEnvironmentAndRemovesCache(t *testing.T) {
	userCache := createFakeUserPoetryCache(t)
	userCacheBefore := snapshotDir(t, userCache)
	fakePoetryWithLock(t, userCache, `echo "Error: cannot resolve dependencies" >&2; exit 1`, "echo Error: cannot resolve dependencies 1>&2\nexit /b 1")
	t.Setenv(poetryCacheDirEnv, "user-cache-from-env")
	t.Setenv(poetryVirtualenvsPathEnv, "user-venvs-from-env")
	workingDir := t.TempDir()
	t.Chdir(workingDir)

	_, restoreEnv, err := installPoetryDeps(technologies.BuildInfoBomGeneratorParams{IsCurationCmd: true})
	require.Error(t, err, "a failing poetry lock must be reported")
	require.NotNil(t, restoreEnv, "the restore function must be returned even when the lock fails")
	isolated := filepath.Join(workingDir, isolatedPoetryCacheDirName)
	assert.DirExists(t, isolated, "the isolated cache exists while the run is in progress")
	assert.NotEqual(t, "user-cache-from-env", os.Getenv(poetryCacheDirEnv))

	require.NoError(t, restoreEnv())
	assert.Equal(t, "user-cache-from-env", os.Getenv(poetryCacheDirEnv))
	assert.Equal(t, "user-venvs-from-env", os.Getenv(poetryVirtualenvsPathEnv))
	assert.NoDirExists(t, isolated, "the isolated cache must be removed even after a failure")
	assert.Equal(t, userCacheBefore, snapshotDir(t, userCache), "the user's cache must not change on a failed run either")
}

func TestInstallPoetryDepsCvsErrorIsPreservedWithIsolatedCache(t *testing.T) {
	userCache := createFakeUserPoetryCache(t)
	fakePoetryWithLock(t, userCache,
		`echo "Because sample-project depends on telnyx (4.87.1) which doesn't match any versions, version solving failed." >&2; exit 1`,
		"echo Because sample-project depends on telnyx (4.87.1) which doesn't match any versions, version solving failed. 1>&2\nexit /b 1",
	)
	unsetEnvForTest(t, poetryCacheDirEnv)
	unsetEnvForTest(t, poetryVirtualenvsPathEnv)
	workingDir := t.TempDir()
	t.Chdir(workingDir)

	_, restoreEnv, err := installPoetryDeps(technologies.BuildInfoBomGeneratorParams{IsCurationCmd: true})
	var cvsErr *CvsBlockedError
	require.ErrorAs(t, err, &cvsErr, "isolating the cache must not change the error type the CVS fallback relies on")
	require.Len(t, cvsErr.Packages, 1)
	assert.Equal(t, "telnyx", cvsErr.Packages[0].Name)
	require.NotNil(t, restoreEnv)
	require.NoError(t, restoreEnv())
	assert.NoDirExists(t, filepath.Join(workingDir, isolatedPoetryCacheDirName))
	_, found := os.LookupEnv(poetryCacheDirEnv)
	assert.False(t, found)
}

func TestInstallPoetryDepsFailsClosedWhenIsolatedCacheCannotBeCreated(t *testing.T) {
	userCache := createFakeUserPoetryCache(t)
	userCacheBefore := snapshotDir(t, userCache)
	recordFile := filepath.Join(t.TempDir(), "record.txt")
	fakePoetryRecordingEnv(t, userCache, recordFile)
	unsetEnvForTest(t, poetryCacheDirEnv)
	unsetEnvForTest(t, poetryVirtualenvsPathEnv)
	workingDir := t.TempDir()
	t.Chdir(workingDir)
	require.NoError(t, os.WriteFile(filepath.Join(workingDir, isolatedPoetryCacheDirName), []byte("in the way"), 0o600))

	_, restoreEnv, err := installPoetryDeps(technologies.BuildInfoBomGeneratorParams{IsCurationCmd: true})
	require.Error(t, err, "without an isolated cache the audit must stop, not fall back to the user's own Poetry cache")
	assert.Contains(t, err.Error(), "failed to create the isolated Poetry cache:")
	assert.Contains(t, err.Error(), isolatedPoetryCacheDirName, "the OS error names the folder that could not be created")
	require.NotNil(t, restoreEnv, "a restore function is always returned")
	assert.NoFileExists(t, recordFile, "poetry lock must not run when the cache could not be isolated")
	_, found := os.LookupEnv(poetryCacheDirEnv)
	assert.False(t, found, "no environment variable may be set")
	require.NoError(t, restoreEnv())
	assert.Equal(t, userCacheBefore, snapshotDir(t, userCache), "the user's cache is untouched")
}

func TestSeedPoetryCacheUnreadableFileSkipsSeeding(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("file permissions can't make a file unreadable on Windows or when running as root")
	}
	userCache := createFakeUserPoetryCache(t)
	locked := filepath.Join(userCache, "cache", "repositories", "pypi-test", "locked")
	writeTestFile(t, locked, "secret")
	require.NoError(t, os.Chmod(locked, 0o000))
	t.Cleanup(func() { _ = os.Chmod(locked, 0o600) })
	isolated := t.TempDir()

	seedPoetryCache(userCache, isolated)

	assert.NoDirExists(t, filepath.Join(isolated, "cache", "repositories"), "a half-copied directory must be removed")
	var leftFiles []string
	require.NoError(t, filepath.WalkDir(isolated, func(path string, entry fs.DirEntry, walkErr error) error {
		require.NoError(t, walkErr)
		if !entry.IsDir() {
			leftFiles = append(leftFiles, path)
		}
		return nil
	}))
	assert.Empty(t, leftFiles, "no copied file is left behind and the run continues with an empty isolated cache")
}

func TestSeedPoetryCacheSymlinkLoopDoesNotHangOrCorrupt(t *testing.T) {
	userCache := createFakeUserPoetryCache(t)
	source := filepath.Join(userCache, "cache", "repositories", "pypi-test")
	if err := os.Symlink(filepath.Join(userCache, "cache"), filepath.Join(source, "loop")); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}
	userCacheBefore := listNoFollow(t, userCache)
	isolated := t.TempDir()

	done := make(chan struct{})
	go func() {
		defer close(done)
		seedPoetryCache(userCache, isolated)
	}()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("seeding must not hang on a symlink loop")
	}

	copied := filepath.Join(isolated, "cache", "repositories", "pypi-test", "release-info")
	if _, err := os.Stat(filepath.Join(isolated, "cache", "repositories")); err == nil {
		assert.FileExists(t, copied, "a directory that exists in the isolated cache must be complete")
	}
	assert.Equal(t, userCacheBefore, listNoFollow(t, userCache), "the user's cache must not change")
}

func TestInstallPoetryDepsConsecutiveRunsDoNotLeakEnvironment(t *testing.T) {
	userCache := createFakeUserPoetryCache(t)
	t.Setenv(poetryCacheDirEnv, "original-cache")
	t.Setenv(poetryVirtualenvsPathEnv, "original-venvs")
	var previousCache string
	for run := 1; run <= 3; run++ {
		recordFile := filepath.Join(t.TempDir(), "record.txt")
		fakePoetryRecordingEnv(t, userCache, recordFile)
		workingDir := t.TempDir()
		t.Chdir(workingDir)

		_, restoreEnv, err := installPoetryDeps(technologies.BuildInfoBomGeneratorParams{IsCurationCmd: true})
		require.NoError(t, err, "run %d", run)
		cache, _ := recordedCacheEnv(t, recordFile)
		assert.Contains(t, cache, isolatedPoetryCacheDirName, "run %d uses its own isolated cache", run)
		assert.NotEqual(t, previousCache, cache, "run %d must not reuse the previous run's cache folder", run)
		previousCache = cache

		require.NoError(t, restoreEnv())
		assert.Equal(t, "original-cache", os.Getenv(poetryCacheDirEnv), "run %d must restore the environment", run)
		assert.Equal(t, "original-venvs", os.Getenv(poetryVirtualenvsPathEnv))
		assert.NoDirExists(t, filepath.Join(workingDir, isolatedPoetryCacheDirName))
	}
}

// TestPoetryRedirectedToIsolatedCacheWithRealPoetry runs a real `poetry lock` (skipped if Poetry is missing) and checks
// that it uses the isolated cache, the user's cache stays unchanged, and the isolated cache is removed afterwards.
func skipUnlessCI(t *testing.T, reason string) {
	t.Helper()
	if os.Getenv("CI") != "" {
		t.Fatalf("%s (this test must run on CI)", reason)
	}
	t.Skip(reason)
}

func TestPoetryRedirectedToIsolatedCacheWithRealPoetry(t *testing.T) {
	if _, err := exec.LookPath("poetry"); err != nil {
		skipUnlessCI(t, "poetry is not installed")
	}
	if _, err := validateMinimumPoetryVersion(CurationPoetryMinimumVersion); err != nil {
		skipUnlessCI(t, fmt.Sprintf("the installed poetry is not supported for curation: %v", err))
	}
	unsetEnvForTest(t, poetryVirtualenvsPathEnv)
	unsetEnvForTest(t, "VIRTUAL_ENV")
	t.Setenv("POETRY_VIRTUALENVS_IN_PROJECT", "false")
	unsetEnvForTest(t, poetryVirtualenvsCreateEnv)
	pyproject := "[tool.poetry]\nname = \"jf-cache-test\"\nversion = \"0.1.0\"\ndescription = \"\"\nauthors = [\"test <test@example.com>\"]\n\n[tool.poetry.dependencies]\npython = \">=3.8\"\n"

	baselineDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(baselineDir, pyprojectToml), []byte(pyproject), 0o600))
	baseline := exec.Command("poetry", "lock", PoetryNoInteractionFlag)
	baseline.Dir = baselineDir
	baseline.Env = append(os.Environ(), poetryCacheDirEnv+"="+t.TempDir())
	if output, err := baseline.CombinedOutput(); err != nil {
		t.Skipf("poetry can't lock a dependency-free project in this environment: %v\n%s", err, output)
	}

	userCache := t.TempDir()
	writeTestFile(t, filepath.Join(userCache, "cache", "repositories", "pypi-test", "known-entry"), "cached")
	writeTestFile(t, filepath.Join(userCache, "virtualenvs", "old-venv", "pyvenv.cfg"), "old")
	userCacheBefore := snapshotDir(t, userCache)
	t.Setenv(poetryCacheDirEnv, userCache)
	workingDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(workingDir, pyprojectToml), []byte(pyproject), 0o600))
	t.Chdir(workingDir)
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(fakeHome, ".cache"))

	_, restoreEnv, err := installPoetryDeps(technologies.BuildInfoBomGeneratorParams{IsCurationCmd: true})
	require.NoError(t, err)
	require.NotNil(t, restoreEnv)
	isolated := filepath.Join(workingDir, isolatedPoetryCacheDirName)
	require.NoError(t, filepath.WalkDir(fakeHome, func(path string, entry fs.DirEntry, walkErr error) error {
		require.NoError(t, walkErr)
		assert.NotContains(t, path, "virtualenv", "virtualenv must not write its own cache under the user's home")
		return nil
	}))

	assert.FileExists(t, filepath.Join(workingDir, poetryLockFile), "the real poetry created the lock file in the temp project")
	assert.FileExists(t, filepath.Join(isolated, "cache", "repositories", "pypi-test", "known-entry"), "the user's cache entry was seeded")
	assert.NoDirExists(t, filepath.Join(isolated, "virtualenvs", "old-venv"), "virtualenvs are never seeded")
	cacheOutput, err := executeCommand("poetry", "config", "cache-dir")
	require.NoError(t, err)
	assert.Equal(t, resolveSymlinks(t, isolated), resolveSymlinks(t, parsePoetryCacheDir(cacheOutput)))
	venvsOutput, err := executeCommand("poetry", "config", "virtualenvs.path")
	require.NoError(t, err)
	venvsPath := parsePoetryCacheDir(venvsOutput)
	assert.Equal(t, poetryVirtualenvsDirName, filepath.Base(venvsPath))
	assert.Equal(t, resolveSymlinks(t, isolated), resolveSymlinks(t, filepath.Dir(venvsPath)))

	require.NoError(t, restoreEnv())
	assert.NoDirExists(t, isolated, "the isolated cache is removed")
	assert.Equal(t, userCache, os.Getenv(poetryCacheDirEnv), "the user's own POETRY_CACHE_DIR is restored")
	assert.Equal(t, userCacheBefore, snapshotDir(t, userCache), "the user's cache is byte-for-byte unchanged")
}

// resolveSymlinks makes paths comparable on systems where the temp dir is a symlink (for example /var on macOS).
func resolveSymlinks(t *testing.T, path string) string {
	t.Helper()
	resolved, err := filepath.EvalSymlinks(path)
	require.NoError(t, err)
	return resolved
}

func TestSetEnvWithRestoreRollsBackWhenSettingFails(t *testing.T) {
	const valid = "JF_TEST_ROLLBACK_VALID_ENV"
	t.Setenv(valid, "original")

	restore, err := setEnvWithRestore(map[string]string{valid: "changed", "JF_TEST_BAD=NAME": "x"})
	require.Error(t, err)
	assert.Nil(t, restore)
	assert.Equal(t, "original", os.Getenv(valid), "variables set before the failure must be rolled back")
}

func TestSeedPoetryCacheSkipsWhenCacheSizeCannotBeDetermined(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("directory permissions can't block reading on Windows or when running as root")
	}
	userCache := createFakeUserPoetryCache(t)
	blocked := filepath.Join(userCache, "cache", "repositories", "pypi-test", "blocked-dir")
	require.NoError(t, os.MkdirAll(blocked, 0o755))
	require.NoError(t, os.Chmod(blocked, 0o000))
	t.Cleanup(func() { _ = os.Chmod(blocked, 0o755) })
	isolated := t.TempDir()

	seedPoetryCache(userCache, isolated)

	entries, err := os.ReadDir(isolated)
	require.NoError(t, err)
	assert.Empty(t, entries, "when the cache can't be inspected nothing is copied")
}

func TestSeedPoetryCacheSkipsASourceThatIsNotADirectory(t *testing.T) {
	userCache := t.TempDir()
	writeTestFile(t, filepath.Join(userCache, "cache", "repositories"), "a regular file where a directory is expected")
	isolated := t.TempDir()

	seedPoetryCache(userCache, isolated)

	entries, err := os.ReadDir(isolated)
	require.NoError(t, err)
	assert.Empty(t, entries, "a source that is not a directory is skipped")
}

func TestWatchInterruptRemovesDirectoryThenTerminates(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "isolated")
	writeTestFile(t, filepath.Join(dir, "cache", "repositories", "pypi-test", "entry"), "x")
	signals := make(chan os.Signal, 1)
	done := make(chan struct{})
	defer close(done)
	notifyStopped := make(chan struct{})
	terminated := make(chan os.Signal, 1)
	go watchInterrupt(techutils.Poetry, dir, signals, done, func() { close(notifyStopped) }, func(sig os.Signal) { terminated <- sig })

	signals <- os.Interrupt // a fake signal: no real signal is ever sent to the test process

	select {
	case sig := <-terminated:
		assert.Equal(t, os.Interrupt, sig)
	case <-time.After(15 * time.Second):
		t.Fatal("the interrupt handler did not run")
	}
	assert.NoDirExists(t, dir, "the isolated cache must be removed when the run is interrupted")
	select {
	case <-notifyStopped:
	default:
		t.Error("the signal notification must be stopped before terminating")
	}
}

func TestWatchInterruptDoesNothingWhenStopped(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "isolated")
	writeTestFile(t, filepath.Join(dir, "entry"), "x")
	signals := make(chan os.Signal, 1)
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		watchInterrupt(techutils.Poetry, dir, signals, done, func() {}, func(os.Signal) { t.Error("must not terminate after being stopped") })
		close(finished)
	}()
	close(done)
	select {
	case <-finished:
	case <-time.After(15 * time.Second):
		t.Fatal("the watcher must return once it is stopped")
	}
	assert.FileExists(t, filepath.Join(dir, "entry"))
}

// TestIsolatePoetryCacheInterruptedDuringSeedingIsRemoved sends a real SIGTERM to a child process while it is still seeding.
func TestIsolatePoetryCacheInterruptedDuringSeedingIsRemoved(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SIGTERM can't be sent to a process on Windows")
	}
	userCache := t.TempDir()
	for i := 0; i < 9000; i++ { // just under the file limit, so seeding takes a few seconds
		writeTestFile(t, filepath.Join(userCache, "cache", "repositories", "pypi-test", fmt.Sprintf("f%d", i)), "x")
	}
	fakePoetryForCache(t, userCache, filepath.Join(t.TempDir(), "record.txt"), false)
	workingDir := t.TempDir()

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperIsolatePoetryCacheUntilKilled$") // #nosec G204 G702 -- re-runs this test binary
	cmd.Env = append(os.Environ(), "JF_TEST_ISOLATE_HELPER_DIR="+workingDir)
	require.NoError(t, cmd.Start())
	isolated := filepath.Join(workingDir, isolatedPoetryCacheDirName)
	require.Eventually(t, func() bool { _, statErr := os.Stat(isolated); return statErr == nil }, 20*time.Second, time.Millisecond)
	require.NoError(t, cmd.Process.Signal(syscall.SIGTERM))

	var exitErr *exec.ExitError
	require.ErrorAs(t, cmd.Wait(), &exitErr, "the process must end because of the signal")
	assert.NoDirExists(t, isolated, "the isolated cache must be removed even when interrupted while seeding")
	assert.NoDirExists(t, workingDir, "the temp project copy must be removed too")
}

// TestHelperIsolatePoetryCacheUntilKilled is the child process of the test above. It does nothing in a normal run.
func TestHelperIsolatePoetryCacheUntilKilled(t *testing.T) {
	dir := os.Getenv("JF_TEST_ISOLATE_HELPER_DIR")
	if dir == "" {
		t.Skip("helper process of TestIsolatePoetryCacheInterruptedDuringSeedingIsRemoved")
	}
	t.Chdir(dir)
	cleanupOnInterrupt(techutils.Poetry, dir) // as getDependencies does for the temp project copy
	_, seed, err := isolatePoetryCache(true)
	require.NoError(t, err)
	seed()
	time.Sleep(30 * time.Second) // waits to be interrupted
}

func TestCleanupOnInterruptStopLeavesDirectoryAlone(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "isolated")
	writeTestFile(t, filepath.Join(dir, "entry"), "x")
	stop := cleanupOnInterrupt(techutils.Poetry, dir)
	stop()
	stop()
	assert.FileExists(t, filepath.Join(dir, "entry"), "stopping the handler must not remove anything")
}

func TestRemoveDirAfterInterruptHandlesMissingDirectory(t *testing.T) {
	removeDirAfterInterrupt(filepath.Join(t.TempDir(), "does-not-exist")) // must return without error or delay
}

func TestInterruptExitCode(t *testing.T) {
	assert.Equal(t, 130, interruptExitCode(os.Interrupt))
	assert.Equal(t, 143, interruptExitCode(syscall.SIGTERM))
	assert.Equal(t, 1, interruptExitCode(syscall.SIGHUP))
}

func TestExecuteCommandDoesNotRunAfterInterrupt(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	interruptReceived.Store(true)
	defer interruptReceived.Store(false)

	_, err := executeCommand("touch", marker)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "interrupted")
	assert.NoFileExists(t, marker)
}

func TestIsolatePoetryCacheDoesNotSeedAfterInterrupt(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	userCache := createFakeUserPoetryCache(t)
	fakePoetryForCache(t, userCache, filepath.Join(t.TempDir(), "record.txt"), false)
	restore, seed, err := isolatePoetryCache(true)
	require.NoError(t, err)
	defer func() { assert.NoError(t, restore()) }()
	interruptReceived.Store(true)
	defer interruptReceived.Store(false)

	seed()

	assert.NoDirExists(t, filepath.Join(isolatedPoetryCacheDirName, "cache"), "nothing is copied once the run is interrupted")
}

// TestGetDependenciesRemovesTempProjectCopyOnSigterm sends a real SIGTERM to a child process while a (fake) `poetry lock` is running.
// The signal goes to that process only, so the running poetry must be stopped by it, or it would recreate the removed folder.
func TestGetDependenciesRemovesTempProjectCopyOnSigterm(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SIGTERM can't be sent to a process on Windows")
	}
	userCache := t.TempDir()
	tempBase := t.TempDir() // the child creates its jfrog.cli.temp.* folder here
	lockStarted := filepath.Join(t.TempDir(), "lock-started")
	fakeBin := t.TempDir()
	writeFakeExecutable(t, fakeBin, "poetry",
		`#!/bin/sh
case "$1" in
  --version) echo "Poetry (version 1.8.0)" ;;
  config) echo "`+userCache+`" ;;
  lock) touch "`+lockStarted+`"; sleep 1; mkdir -p "$POETRY_CACHE_DIR/late" ;;
  *) echo "unexpected call: $*" >&2; exit 2 ;;
esac
`, "")
	project := t.TempDir()
	writeTestFile(t, filepath.Join(project, "pyproject.toml"), "[tool.poetry]\nname = \"sample\"\n")

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperGetDependenciesUntilKilled$") // #nosec G204 G702 -- re-runs this test binary
	cmd.Env = append(os.Environ(), "JF_TEST_GETDEPS_PROJECT="+project, "TMPDIR="+tempBase)
	require.NoError(t, cmd.Start())
	require.Eventually(t, func() bool { _, statErr := os.Stat(lockStarted); return statErr == nil }, 30*time.Second, 10*time.Millisecond)
	entries, err := os.ReadDir(tempBase)
	require.NoError(t, err)
	require.NotEmpty(t, entries, "the temp project copy must exist while poetry lock runs")
	require.NoError(t, cmd.Process.Signal(syscall.SIGTERM))

	var exitErr *exec.ExitError
	require.ErrorAs(t, cmd.Wait(), &exitErr, "the process must end because of the signal")
	time.Sleep(2 * time.Second) // a poetry that kept running would recreate the folder by now
	entries, err = os.ReadDir(tempBase)
	require.NoError(t, err)
	assert.Empty(t, entries, "the temp project copy, with the isolated cache inside it, must be removed and stay removed")
}

// TestHelperGetDependenciesUntilKilled is the child process of the test above. It does nothing in a normal run.
func TestHelperGetDependenciesUntilKilled(t *testing.T) {
	project := os.Getenv("JF_TEST_GETDEPS_PROJECT")
	if project == "" {
		t.Skip("helper process of TestGetDependenciesRemovesTempProjectCopyOnSigterm")
	}
	t.Chdir(project)
	_, _, _, _, _ = getDependencies(technologies.BuildInfoBomGeneratorParams{IsCurationCmd: true}, techutils.Poetry) //nolint:dogsled // only the interruption matters here
}

func TestWatchInterruptStopsListeningBeforeRemovingTheDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "isolated")
	writeTestFile(t, filepath.Join(dir, "entry"), "x")
	signals := make(chan os.Signal, 1)
	done := make(chan struct{})
	defer close(done)
	existedWhenStopped := make(chan bool, 1)
	terminated := make(chan struct{})
	go watchInterrupt(techutils.Poetry, dir, signals, done, func() { _, statErr := os.Stat(dir); existedWhenStopped <- statErr == nil }, func(os.Signal) { close(terminated) })

	signals <- os.Interrupt
	<-terminated

	assert.True(t, <-existedWhenStopped, "a second Ctrl+C must already end the process while the folder is being removed")
}

func TestRemoveDirAfterInterruptLeavesTheWorkingDirectoryFirst(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "isolated")
	writeTestFile(t, filepath.Join(dir, "entry"), "x")
	t.Chdir(dir)

	removeDirAfterInterrupt(dir)

	assert.NoDirExists(t, dir)
	wd, err := os.Getwd()
	require.NoError(t, err)
	assert.False(t, isSubPath(dir, wd), "the process must not stay inside the removed folder")
}

func TestTrackRunningCommandStopsCommandStartedAfterInterrupt(t *testing.T) {
	interruptReceived.Store(true)
	defer interruptReceived.Store(false)
	cmd := exec.Command("sleep", "30")
	require.NoError(t, cmd.Start())
	untrack := trackRunningCommand(cmd.Process)
	defer untrack()

	var exitErr *exec.ExitError
	assert.ErrorAs(t, cmd.Wait(), &exitErr, "a command started after the interrupt must be stopped at once")
}

func TestKillRunningCommandsStopsATrackedCommand(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	require.NoError(t, cmd.Start())
	untrack := trackRunningCommand(cmd.Process)
	defer untrack()

	killRunningCommands()

	var exitErr *exec.ExitError
	assert.ErrorAs(t, cmd.Wait(), &exitErr)
}

func TestDirStatsRejectsSymlinks(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "a"), "x")
	if err := os.Symlink(t.TempDir(), filepath.Join(dir, "link")); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}
	_, _, err := dirStats(dir)
	assert.ErrorContains(t, err, "symlink")
}

func TestSeedPoetryCacheSkipsSymlinks(t *testing.T) {
	outside := t.TempDir()
	writeTestFile(t, filepath.Join(outside, "big"), "must-not-be-copied")

	t.Run("symlinked cache/repositories", func(t *testing.T) {
		userCache := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(userCache, "cache"), 0o700))
		if err := os.Symlink(outside, filepath.Join(userCache, "cache", "repositories")); err != nil {
			t.Skipf("symlinks are not available here: %v", err)
		}
		isolated := t.TempDir()
		seedPoetryCache(userCache, isolated)
		assert.NoDirExists(t, filepath.Join(isolated, "cache", "repositories"))
	})
	t.Run("symlink inside cache/repositories", func(t *testing.T) {
		userCache := createFakeUserPoetryCache(t)
		if err := os.Symlink(outside, filepath.Join(userCache, "cache", "repositories", "pypi-test", "link")); err != nil {
			t.Skipf("symlinks are not available here: %v", err)
		}
		isolated := t.TempDir()
		seedPoetryCache(userCache, isolated)
		assert.NoDirExists(t, filepath.Join(isolated, "cache", "repositories"), "nothing is copied when a symlink could bypass the limits")
	})
}

func TestIsolatedCacheRemovalFailureDoesNotFailTheAudit(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder that can't be emptied, which Windows and root can always do")
	}
	t.Chdir(t.TempDir())
	t.Setenv(poetryCacheDirEnv, "")
	restore, _, err := isolatePoetryCache(true)
	require.NoError(t, err)
	locked := filepath.Join(isolatedPoetryCacheDirName, "locked")
	writeTestFile(t, filepath.Join(locked, "file"), "x")
	require.NoError(t, os.Chmod(locked, 0o500))
	defer func() { assert.NoError(t, os.Chmod(locked, 0o700)) }()

	assert.NoError(t, restore(), "a leftover cache is logged, it must not fail the audit")
}

// fakePoetryHonoringCacheEnv is a fake `poetry` that, like the real one, reports POETRY_CACHE_DIR for `config cache-dir`
// (or defaultCache when it is unset), treats a poetry.lock file as up to date, and records what `lock` ran with.
func fakePoetryHonoringCacheEnv(t *testing.T, defaultCache, recordFile, poetryVersion string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake poetry is a shell script")
	}
	writeFakeExecutable(t, t.TempDir(), "poetry",
		`#!/bin/sh
case "$1" in
  --version) echo "Poetry (version `+poetryVersion+`)" ;;
  config) echo "${POETRY_CACHE_DIR:-`+defaultCache+`}" ;;
  check) exit 0 ;;
  lock)
    echo "create=$POETRY_VIRTUALENVS_CREATE" >> "`+recordFile+`"
    if [ -f "$POETRY_CACHE_DIR/cache/repositories/pypi-test/release-info" ]; then echo "seeded" >> "`+recordFile+`"; fi
    ;;
  *) echo "unexpected call: $*" >&2; exit 2 ;;
esac
`, "")
}

func TestInstallPoetryDepsSeedsFromUserCacheSetByEnvironment(t *testing.T) {
	userCache := createFakeUserPoetryCache(t)
	recordFile := filepath.Join(t.TempDir(), "record.txt")
	fakePoetryHonoringCacheEnv(t, filepath.Join(t.TempDir(), "unused-default"), recordFile, "2.4.1")
	t.Setenv(poetryCacheDirEnv, userCache) // a user-set POETRY_CACHE_DIR must still be found, not replaced by the isolated one
	t.Chdir(t.TempDir())

	_, restoreEnv, err := installPoetryDeps(technologies.BuildInfoBomGeneratorParams{IsCurationCmd: true})
	require.NoError(t, err)

	recorded, readErr := os.ReadFile(recordFile)
	require.NoError(t, readErr)
	assert.Contains(t, string(recorded), "seeded")
	assert.Contains(t, string(recorded), "create=false", "lock must not create a virtualenv")
	require.NoError(t, restoreEnv())
	assert.Equal(t, userCache, os.Getenv(poetryCacheDirEnv))
}

func TestInstallPoetryDepsDoesNotSeedWhenLockIsUpToDate(t *testing.T) {
	userCache := createFakeUserPoetryCache(t)
	recordFile := filepath.Join(t.TempDir(), "record.txt")
	fakePoetryHonoringCacheEnv(t, userCache, recordFile, "2.4.1")
	unsetEnvForTest(t, poetryCacheDirEnv)
	workingDir := t.TempDir()
	writeTestFile(t, filepath.Join(workingDir, poetryLockFile), "# fresh lock")
	t.Chdir(workingDir)

	_, restoreEnv, err := installPoetryDeps(technologies.BuildInfoBomGeneratorParams{IsCurationCmd: true})
	require.NoError(t, err)

	assert.NoDirExists(t, filepath.Join(workingDir, isolatedPoetryCacheDirName, "cache"), "a lock that is not regenerated must not pay for seeding")
	assert.NoFileExists(t, recordFile, "poetry lock must not run")
	require.NoError(t, restoreEnv())
}

func TestInstallPoetryDepsKeepsVirtualenvCreationOnPoetry1(t *testing.T) {
	recordFile := filepath.Join(t.TempDir(), "record.txt")
	fakePoetryHonoringCacheEnv(t, t.TempDir(), recordFile, "1.8.0")
	unsetEnvForTest(t, poetryCacheDirEnv)
	unsetEnvForTest(t, poetryVirtualenvsCreateEnv)
	t.Chdir(t.TempDir())

	_, restoreEnv, err := installPoetryDeps(technologies.BuildInfoBomGeneratorParams{IsCurationCmd: true})
	require.NoError(t, err)

	recorded, readErr := os.ReadFile(recordFile)
	require.NoError(t, readErr)
	assert.Contains(t, string(recorded), "create=\n", "Poetry 1.x is left to create its virtualenv: without one it needs distutils, which Python 3.12+ lacks")
	require.NoError(t, restoreEnv())
}

// The source credentials must reach `poetry lock` through the environment only: never on a command line, and removed afterwards.
func TestInstallPoetryDepsPassesCredentialsThroughEnvironmentOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake poetry is a shell script")
	}
	record := filepath.Join(t.TempDir(), "record.txt")
	writeFakeExecutable(t, t.TempDir(), "poetry", `#!/bin/sh
echo "args: $*" >> "`+record+`"
case "$1" in
  --version) echo "Poetry (version 2.4.1)" ;;
  config) ;;
  lock) echo "lock-env: user=$POETRY_HTTP_BASIC_JF_SRC_USERNAME password=$POETRY_HTTP_BASIC_JF_SRC_PASSWORD" >> "`+record+`" ;;
  *) echo "unexpected call: $*" >&2; exit 2 ;;
esac
`, "")
	unsetEnvForTest(t, poetryCacheDirEnv)
	unsetEnvForTest(t, "POETRY_HTTP_BASIC_JF_SRC_USERNAME")
	unsetEnvForTest(t, "POETRY_HTTP_BASIC_JF_SRC_PASSWORD")
	workingDir := t.TempDir()
	writeTestFile(t, filepath.Join(workingDir, pyprojectToml), "[tool.poetry]\nname=\"x\"\nversion=\"0.1.0\"\n\n[[tool.poetry.source]]\nname=\"jf-src\"\nurl=\"http://127.0.0.1:9/artifactory/api/pypi/jf-src/simple\"\n")
	t.Chdir(workingDir)
	_, restoreEnv, err := installPoetryDeps(technologies.BuildInfoBomGeneratorParams{
		IsCurationCmd: true, DependenciesRepository: "jf-src",
		ServerDetails: &config.ServerDetails{ArtifactoryUrl: "http://127.0.0.1:9/artifactory/", User: "curuser", Password: "SECRET-PW"}, // #nosec G101 -- test fixture
	})
	require.NoError(t, err)
	recorded, readErr := os.ReadFile(record)
	require.NoError(t, readErr)
	for _, line := range strings.Split(string(recorded), "\n") {
		if strings.HasPrefix(line, "args:") {
			assert.NotContains(t, line, "SECRET-PW", "the password must never be on a command line")
			assert.NotContains(t, line, "http-basic", "credentials must not be saved through `poetry config http-basic`")
		}
	}
	assert.Contains(t, string(recorded), "lock-env: user=curuser password=SECRET-PW")
	require.NoError(t, restoreEnv())
	_, found := os.LookupEnv("POETRY_HTTP_BASIC_JF_SRC_PASSWORD")
	assert.False(t, found, "the credential variables are removed when the run ends")
}

func TestInstallPoetryDepsSeedsBeforeLockWhenLockIsStale(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake poetry is a shell script")
	}
	userCache := createFakeUserPoetryCache(t)
	record := filepath.Join(t.TempDir(), "record.txt")
	writeFakeExecutable(t, t.TempDir(), "poetry", `#!/bin/sh
case "$1" in
  --version) echo "Poetry (version 2.4.1)" ;;
  config) echo "`+userCache+`" ;;
  check) exit 1 ;;
  lock)
    if [ -f "$POETRY_CACHE_DIR/cache/repositories/pypi-test/release-info" ]; then echo "seeded" > "`+record+`"; else echo "not-seeded" > "`+record+`"; fi ;;
  *) echo "unexpected call: $*" >&2; exit 2 ;;
esac
`, "")
	unsetEnvForTest(t, poetryCacheDirEnv)
	workingDir := t.TempDir()
	writeTestFile(t, filepath.Join(workingDir, poetryLockFile), "# stale lock")
	t.Chdir(workingDir)
	_, restoreEnv, err := installPoetryDeps(technologies.BuildInfoBomGeneratorParams{IsCurationCmd: true})
	require.NoError(t, err)
	require.NoError(t, restoreEnv())
	recorded, readErr := os.ReadFile(record)
	require.NoError(t, readErr)
	assert.Equal(t, "seeded\n", string(recorded), "a stale lock is re-resolved, so the release-info cache must be seeded before poetry lock")
}

var testPipReportEnvironment = map[string]string{
	"implementation_name":            "cpython",
	"implementation_version":         "3.13.1",
	"os_name":                        "posix",
	"platform_machine":               "arm64",
	"platform_python_implementation": "CPython",
	"platform_release":               "25.6.0",
	"platform_system":                "Darwin",
	"python_full_version":            "3.13.1",
	"python_version":                 "3.13",
	"sys_platform":                   "darwin",
}

func TestEvaluateMarker(t *testing.T) {
	tests := []struct {
		marker   string
		extra    string
		expected bool
	}{
		{`python_version >= "3.8"`, "", true},
		{`python_version < "3.8"`, "", false},
		{`python_version < "3.10"`, "", false},
		{`python_version == "3.*"`, "", true},
		{`python_version != "3.13.*"`, "", false},
		{`python_full_version ~= "3.13.0"`, "", true},
		{`python_full_version ~= "3.12.0"`, "", false},
		{`python_full_version > "3.13.1rc1"`, "", true},
		{`sys_platform == "win32"`, "", false},
		{`sys_platform == "win32" or platform_system == "Darwin"`, "", true},
		{`(sys_platform == "win32" or python_version < "3.8") and extra == "socks"`, "socks", false},
		{`extra == "socks"`, "", false},
		{`extra == "socks"`, "socks", true},
		{`extra == 'Use-Chardet_On.Py3'`, "use-chardet-on-py3", true},
		{`"arm" in platform_machine`, "", true},
		{`platform_machine not in "x86_64 amd64"`, "", true},
		{`platform_python_implementation == "CPython" and python_version >= "3.6" and extra == "crt"`, "crt", true},
		{`os.name == "posix"`, "", true},
	}
	for _, test := range tests {
		t.Run(test.marker+"|"+test.extra, func(t *testing.T) {
			result, err := evaluateMarker(test.marker, testPipReportEnvironment, test.extra)
			require.NoError(t, err)
			assert.Equal(t, test.expected, result)
		})
	}
	for _, invalid := range []string{`python_version >=`, `unknown_var == "1"`, `(python_version >= "3"`, `python_version "3"`} {
		_, err := evaluateMarker(invalid, testPipReportEnvironment, "")
		assert.Error(t, err, invalid)
	}
}

func TestParsePipRequirement(t *testing.T) {
	req, err := parsePipRequirement(`PySocks!=1.5.7,>=1.5.6; extra == "socks"`)
	require.NoError(t, err)
	assert.Equal(t, pipRequirement{canonicalName: "pysocks", marker: `extra == "socks"`}, req)

	req, err = parsePipRequirement(`botocore (<1.24.0,>=1.23.0)`)
	require.NoError(t, err)
	assert.Equal(t, pipRequirement{canonicalName: "botocore"}, req)

	req, err = parsePipRequirement(`Foo_Bar[ Socks , crt ]>=1 ; python_version < "3.8"`)
	require.NoError(t, err)
	assert.Equal(t, pipRequirement{canonicalName: "foo-bar", extras: []string{"Socks", "crt"}, marker: `python_version < "3.8"`}, req)

	_, err = parsePipRequirement(`;`)
	assert.Error(t, err)
}

const testPipReport = `{
  "version": "1",
  "install": [
    {"download_info": {"url": "https://rt/artifactory/api/curation/audit/api/pypi/pypi-repo/packages/requests-2.31.0-py3-none-any.whl"}, "requested": true, "requested_extras": ["socks"],
     "metadata": {"name": "requests", "version": "2.31.0", "requires_dist": ["charset-normalizer<4,>=2", "idna<4,>=2.5", "urllib3<3,>=1.21.1", "certifi>=2017.4.17", "PySocks!=1.5.7,>=1.5.6; extra == \"socks\"", "chardet<6,>=3.0.2; extra == \"use_chardet_on_py3\""]}},
    {"download_info": {"url": "https://rt/artifactory/api/curation/audit/api/pypi/pypi-repo/packages/charset_normalizer-3.4.0.whl"}, "requested": false,
     "metadata": {"name": "charset-normalizer", "version": "3.4.0"}},
    {"download_info": {"url": "https://rt/artifactory/api/curation/audit/api/pypi/pypi-repo/packages/idna-3.10.whl"}, "requested": false,
     "metadata": {"name": "idna", "version": "3.10"}},
    {"download_info": {"url": "https://rt/artifactory/api/curation/audit/api/pypi/pypi-repo/packages/urllib3-1.26.4.whl"}, "requested": true,
     "metadata": {"name": "urllib3", "version": "1.26.4", "requires_dist": ["brotlipy>=0.6.0; extra == \"brotli\"", "certifi; extra == \"secure\""]}},
    {"download_info": {"url": "https://rt/artifactory/api/curation/audit/api/pypi/pypi-repo/packages/certifi-2024.8.30.whl"}, "requested": false,
     "metadata": {"name": "certifi", "version": "2024.8.30"}},
    {"download_info": {"url": "https://rt/artifactory/api/curation/audit/api/pypi/pypi-repo/packages/PySocks-1.7.1.whl"}, "requested": false,
     "metadata": {"name": "PySocks", "version": "1.7.1", "requires_dist": ["win-inet-pton; sys_platform == \"win32\" and python_version == \"2.7\""]}},
    {"download_info": {"url": "https://rt/artifactory/api/curation/audit/api/pypi/pypi-repo/packages/typing_extensions-4.12.2.whl"}, "requested": false,
     "metadata": {"name": "typing_extensions", "version": "4.12.2"}},
    {"download_info": {"url": "https://rt/artifactory/api/curation/audit/api/pypi/pypi-repo/packages/my_lib-1.0.whl"}, "requested": true,
     "metadata": {"name": "My_Lib", "version": "1.0", "requires_dist": ["typing-extensions>=4; python_version >= \"3.8\"", "urllib3[secure]"]}}
  ],
  "environment": {"python_version": "3.13", "sys_platform": "darwin", "platform_system": "Darwin", "python_full_version": "3.13.1"}
}`

func TestBuildPipDependencyGraphFromReport(t *testing.T) {
	report := &pypiReport{}
	require.NoError(t, json.Unmarshal([]byte(testPipReport), report))

	rootDetected, graph, direct := buildPipDependencyGraphFromReport(report, false)
	assert.False(t, rootDetected)
	assert.Equal(t, []string{"requests:2.31.0", "my-lib:1.0"}, direct, "urllib3 is requested but required by requests, so it stays under its parents")
	assert.Equal(t, map[string][]string{
		"requests:2.31.0":          {"charset-normalizer:3.4.0", "idna:3.10", "urllib3:1.26.4", "certifi:2024.8.30", "pysocks:1.7.1"},
		"charset-normalizer:3.4.0": nil,
		"idna:3.10":                nil,
		"urllib3:1.26.4":           {"certifi:2024.8.30"},
		"certifi:2024.8.30":        nil,
		"pysocks:1.7.1":            nil,
		"typing-extensions:4.12.2": nil,
		"my-lib:1.0":               {"typing-extensions:4.12.2", "urllib3:1.26.4"},
	}, graph)

	urls := getPipDownloadUrlsFromReport(report)
	assert.Len(t, urls, 8)
	assert.Equal(t, "https://rt/artifactory/api/pypi/pypi-repo/packages/PySocks-1.7.1.whl", urls[PythonPackageTypeIdentifier+"pysocks:1.7.1"])
}

func TestBuildPipDependencyGraphFromReportLocalProject(t *testing.T) {
	report := &pypiReport{Environment: testPipReportEnvironment, Install: []pypiReportInfo{
		{DownloadInfo: pypiDownloadInfo{Url: "file:///tmp/project", DirInfo: &struct{}{}}, Requested: true,
			MetaData: pypiMetaData{Name: "pip-example", Version: "1.2.3", RequiresDist: []string{"pexpect==4.8.0"}}},
		{Requested: false, MetaData: pypiMetaData{Name: "pexpect", Version: "4.8.0", RequiresDist: []string{"ptyprocess>=0.5"}}},
		{Requested: false, MetaData: pypiMetaData{Name: "ptyprocess", Version: "0.7.0"}},
		{Requested: false, MetaData: pypiMetaData{Name: "orphan", Version: "1.0"}},
	}}
	rootDetected, graph, direct := buildPipDependencyGraphFromReport(report, true)
	assert.True(t, rootDetected)
	assert.Equal(t, []string{"pip-example:1.2.3"}, direct)
	assert.Equal(t, []string{"pexpect:4.8.0", "orphan:1.0"}, graph["pip-example:1.2.3"])
	assert.Equal(t, []string{"ptyprocess:0.7.0"}, graph["pexpect:4.8.0"])

	rootDetected, _, direct = buildPipDependencyGraphFromReport(report, false)
	assert.False(t, rootDetected)
	assert.Equal(t, []string{"pip-example:1.2.3", "orphan:1.0"}, direct)
}

func TestBuildPipDependencyGraphFromReportSelfRequiringExtra(t *testing.T) {
	// Like dask[complete], which requires dask[array,dataframe]: the extras' dependencies are added, but dask isn't its own child.
	report := &pypiReport{Environment: testPipReportEnvironment, Install: []pypiReportInfo{
		{Requested: true, RequestedExtras: []string{"complete"}, MetaData: pypiMetaData{Name: "dask", Version: "2024.8.0", RequiresDist: []string{
			`dask[array,dataframe]; extra == "complete"`, `numpy>=1.24; extra == "array"`, `pandas>=2.0; extra == "dataframe"`, "toolz>=0.10"}}},
		{MetaData: pypiMetaData{Name: "numpy", Version: "2.1.0"}},
		{MetaData: pypiMetaData{Name: "pandas", Version: "2.2.2", RequiresDist: []string{"numpy>=1.26"}}},
		{MetaData: pypiMetaData{Name: "toolz", Version: "0.12.1"}},
	}}
	_, graph, direct := buildPipDependencyGraphFromReport(report, false)
	assert.Equal(t, []string{"dask:2024.8.0"}, direct)
	assert.NotContains(t, graph["dask:2024.8.0"], "dask:2024.8.0")
	assert.ElementsMatch(t, []string{"numpy:2.1.0", "pandas:2.2.2", "toolz:0.12.1"}, graph["dask:2024.8.0"])
	assert.Equal(t, []string{"numpy:2.1.0"}, graph["pandas:2.2.2"])

	root := &utils.GraphNode{Id: "root", Nodes: []*utils.GraphNode{}}
	uniqueDeps := datastructures.MakeSet[string]()
	for _, dependency := range direct {
		node := &utils.GraphNode{Id: PythonPackageTypeIdentifier + dependency, Nodes: []*utils.GraphNode{}, Parent: root}
		root.Nodes = append(root.Nodes, node)
		populatePythonDependencyTree(node, graph, uniqueDeps)
	}
	for _, child := range root.Nodes[0].Nodes {
		assert.NotEqual(t, PythonPackageTypeIdentifier+"dask:2024.8.0", child.Id, "dask isn't listed under itself")
	}
}

func TestBuildPipDependencyGraphFromReportFrozenRequirements(t *testing.T) {
	report := &pypiReport{Environment: testPipReportEnvironment, Install: []pypiReportInfo{
		{Requested: true, MetaData: pypiMetaData{Name: "requests", Version: "2.31.0", RequiresDist: []string{"urllib3<3,>=1.21.1", "idna<4,>=2.5"}}},
		{Requested: true, MetaData: pypiMetaData{Name: "urllib3", Version: "1.26.18"}},
		{Requested: true, MetaData: pypiMetaData{Name: "idna", Version: "3.7"}},
	}}
	rootDetected, graph, direct := buildPipDependencyGraphFromReport(report, false)
	assert.False(t, rootDetected)
	assert.Equal(t, []string{"requests:2.31.0"}, direct)
	assert.ElementsMatch(t, []string{"urllib3:1.26.18", "idna:3.7"}, graph["requests:2.31.0"])

	cycle := &pypiReport{Environment: testPipReportEnvironment, Install: []pypiReportInfo{
		{Requested: true, MetaData: pypiMetaData{Name: "a", Version: "1", RequiresDist: []string{"b"}}},
		{Requested: true, MetaData: pypiMetaData{Name: "b", Version: "1", RequiresDist: []string{"a"}}},
		{Requested: true, MetaData: pypiMetaData{Name: "c", Version: "1"}},
	}}
	_, _, direct = buildPipDependencyGraphFromReport(cycle, false)
	assert.Equal(t, []string{"c:1", "a:1"}, direct)
	onlyCycle := &pypiReport{Environment: testPipReportEnvironment, Install: cycle.Install[:2]}
	_, _, direct = buildPipDependencyGraphFromReport(onlyCycle, false)
	assert.Equal(t, []string{"a:1", "b:1"}, direct)
}

func TestPipGraphKeyMatchesPipdeptree(t *testing.T) {
	for name, expected := range map[string]string{
		"typing_extensions": "typing-extensions:1",
		"ruamel.yaml":       "ruamel.yaml:1",
		"Flask-SQLAlchemy":  "flask-sqlalchemy:1",
		"zope.interface":    "zope.interface:1",
		"My__Odd--Name":     "my-odd-name:1",
	} {
		assert.Equal(t, expected, pypiReportInfo{MetaData: pypiMetaData{Name: name, Version: "1"}}.graphKey())
	}
}

func TestCleanupTempDirOnInterrupt(t *testing.T) {
	assert.True(t, cleanupTempDirOnInterrupt(techutils.Pip, true))
	assert.True(t, cleanupTempDirOnInterrupt(techutils.Poetry, true))
	assert.True(t, cleanupTempDirOnInterrupt(techutils.Pipenv, true))
	assert.False(t, cleanupTempDirOnInterrupt(techutils.Pip, false))
}

func TestGetCurationPipEnv(t *testing.T) {
	workingDir := t.TempDir()
	t.Chdir(workingDir)
	env, err := getCurationPipEnv()
	require.NoError(t, err)
	pipTempDir := filepath.Join(workingDir, curationPipTempDirName)
	assert.Equal(t, []string{"PIP_NO_CACHE_DIR=1", "TMPDIR=" + pipTempDir, "TEMP=" + pipTempDir, "TMP=" + pipTempDir,
		"VIRTUALENV_OVERRIDE_APP_DATA=" + filepath.Join(pipTempDir, "virtualenv-app-data")}, env)
	assert.DirExists(t, pipTempDir)

	pythonPath, windowsPyArg := pythonutils.GetPython3Executable(true)
	args := []string{"-c", "import tempfile; print(tempfile.gettempdir())"}
	if windowsPyArg != "" {
		args = append([]string{windowsPyArg}, args...)
	}
	output, err := executeCommandWithEnv(env, pythonPath, args...)
	require.NoError(t, err)
	actual, err := filepath.EvalSymlinks(strings.TrimSpace(output))
	require.NoError(t, err)
	expected, err := filepath.EvalSymlinks(pipTempDir)
	require.NoError(t, err)
	assert.Equal(t, expected, actual)
}

func TestParsePipVersion(t *testing.T) {
	assert.Equal(t, "23.0.1", parsePipVersion("pip 23.0.1 from /venv/lib/python3.11/site-packages/pip (python 3.11)\n"))
	assert.Equal(t, "24.0", parsePipVersion("Could not find platform independent libraries <prefix>\npip 24.0 from /venv/pip (python 3.12)"))
	assert.Equal(t, "", parsePipVersion("Could not find platform independent libraries <prefix>"))
	assert.Equal(t, "", parsePipVersion(""))
}

func TestRemoveOldCurationPipCache(t *testing.T) {
	jfrogHome := t.TempDir()
	t.Setenv("JFROG_CLI_HOME_DIR", jfrogHome)
	curationCacheDir, err := securityutils.GetCurationCacheFolder()
	require.NoError(t, err)
	oldPipCache := filepath.Join(curationCacheDir, "pip")
	otherCache := filepath.Join(curationCacheDir, "maven")
	require.NoError(t, os.MkdirAll(filepath.Join(oldPipCache, "selfcheck"), 0o700))
	require.NoError(t, os.MkdirAll(otherCache, 0o700))

	removeOldCurationPipCache()
	assert.NoDirExists(t, oldPipCache)
	assert.DirExists(t, otherCache, "other package managers' caches are still used")
	removeOldCurationPipCache() // nothing to remove
}

func TestSetPipVirtualEnvPathVirtualenvFallbackEnv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh scripts as fake python and virtualenv")
	}
	t.Chdir(t.TempDir())
	dir := t.TempDir()
	record := filepath.Join(dir, "record.txt")
	writeFakeExecutable(t, dir, "python3", "#!/bin/sh\nexit 1\n", "")
	writeFakeExecutable(t, dir, "virtualenv", "#!/bin/sh\necho \"$VIRTUALENV_OVERRIDE_APP_DATA\" > \""+record+"\"\n", "")
	restoreEnv, err := setPipVirtualEnvPath([]string{"VIRTUALENV_OVERRIDE_APP_DATA=/jf/temp/.jfrog-pip-tmp/virtualenv-app-data"})
	require.NoError(t, err)
	defer func() { assert.NoError(t, restoreEnv()) }()
	recorded, err := os.ReadFile(record)
	require.NoError(t, err)
	assert.Equal(t, "/jf/temp/.jfrog-pip-tmp/virtualenv-app-data", strings.TrimSpace(string(recorded)))
}

// writeSourceOnlyPackage writes sdistpkg-1.0.tar.gz, a source-only package whose in-tree build backend records,
// into recordFile, the temp dir, working dir and PIP_NO_CACHE_DIR it sees while pip builds its metadata.
func writeSourceOnlyPackage(t *testing.T, dir, recordFile string) string {
	t.Helper()
	files := map[string]string{
		"PKG-INFO":       "Metadata-Version: 2.1\nName: sdistpkg\nVersion: 1.0\n",
		"pyproject.toml": "[build-system]\nrequires = []\nbuild-backend = \"backend\"\nbackend-path = [\".\"]\n",
		"backend.py": `import json, os, tempfile

def get_requires_for_build_wheel(config_settings=None):
    return []

def prepare_metadata_for_build_wheel(metadata_directory, config_settings=None):
    with open(` + "r'" + recordFile + "'" + `, "w") as f:
        json.dump({"tempdir": tempfile.gettempdir(), "cwd": os.getcwd(), "noCache": os.environ.get("PIP_NO_CACHE_DIR", "")}, f)
    dist_info = os.path.join(metadata_directory, "sdistpkg-1.0.dist-info")
    os.makedirs(dist_info)
    with open(os.path.join(dist_info, "METADATA"), "w") as f:
        f.write("Metadata-Version: 2.1\nName: sdistpkg\nVersion: 1.0\n")
    return "sdistpkg-1.0.dist-info"

def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    raise RuntimeError("curation runs pip with --dry-run, so no wheel is built")
`,
	}
	sdistPath := filepath.Join(dir, "sdistpkg-1.0.tar.gz")
	sdistFile, err := os.Create(sdistPath)
	require.NoError(t, err)
	gzipWriter := gzip.NewWriter(sdistFile)
	tarWriter := tar.NewWriter(gzipWriter)
	for name, content := range files {
		require.NoError(t, tarWriter.WriteHeader(&tar.Header{Name: "sdistpkg-1.0/" + name, Mode: 0o644, Size: int64(len(content))}))
		_, err = tarWriter.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, tarWriter.Close())
	require.NoError(t, gzipWriter.Close())
	require.NoError(t, sdistFile.Close())
	return sdistPath
}

// Runs on every OS in CI (Windows included): a source-only package is built in jf's temp dir, without the pip cache.
func TestBuildPipDependencyTreeSourceOnlyPackageForCuration(t *testing.T) {
	t.Setenv("JFROG_CLI_HOME_DIR", t.TempDir())
	pipCacheDir := filepath.Join(t.TempDir(), "pip-cache")
	t.Setenv("PIP_CACHE_DIR", pipCacheDir)
	packagesDir := t.TempDir()
	recordFile := filepath.Join(packagesDir, "build-record.json")
	sdistPath := writeSourceOnlyPackage(t, packagesDir, recordFile)
	projectDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(projectDir, "requirements.txt"), []byte(filepath.ToSlash(sdistPath)+"\n"), 0o600))
	t.Chdir(projectDir)

	params := technologies.BuildInfoBomGeneratorParams{IsCurationCmd: true, PipRequirementsFile: "requirements.txt", InstallCommandArgs: []string{"--no-index"}}
	_, uniqueDeps, _, err := BuildDependencyTree(params, techutils.Pip)
	require.NoError(t, err)
	assert.Contains(t, uniqueDeps, PythonPackageTypeIdentifier+"sdistpkg:1.0")

	recordContent, err := os.ReadFile(recordFile)
	require.NoError(t, err, "pip should build the source-only package's metadata")
	var record struct{ Tempdir, Cwd, NoCache string }
	require.NoError(t, json.Unmarshal(recordContent, &record))
	assert.Equal(t, "1", record.NoCache, "the build sub-process gets PIP_NO_CACHE_DIR")
	assert.Contains(t, record.Tempdir, curationPipTempDirName, "the build's temp dir is inside jf's temp dir")
	assert.Contains(t, record.Cwd, curationPipTempDirName, "the package is unpacked and built inside jf's temp dir")
	assert.NoDirExists(t, pipCacheDir, "nothing is written to the pip cache")
	assert.NoDirExists(t, filepath.Join(os.Getenv("JFROG_CLI_HOME_DIR"), "curation", "cache", "pip"))
}

func TestUpgradePipVersionWithOutputBeforeVersion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses an sh script as a fake python")
	}
	dir := t.TempDir()
	record := filepath.Join(dir, "record.txt")
	writeFakeExecutable(t, dir, "python", `#!/bin/sh
if [ "$3" = "--version" ]; then echo "Could not find platform independent libraries <prefix>"; echo "pip 24.0 from /fake/pip (python 3.12)"; exit 0; fi
echo "args: $*" > "`+record+`"
`, "")
	pipVersion, err := upgradePipVersion("", nil)
	require.NoError(t, err)
	assert.Equal(t, "24.0", pipVersion)
	assert.NoFileExists(t, record, "pip 24.0 is new enough, so no upgrade runs")
	assert.NoError(t, validateMinimumPipVersion(pipVersion))
}

// fakePipForUpgrade installs a fake `python` whose pip starts at startVersion. Each `pip install --upgrade pip` is recorded
// (args and env) in the returned file, then moves pip to viaCuration (when run with -i) or viaDefaultIndex; "fail" exits 1.
func fakePipForUpgrade(t *testing.T, startVersion, viaCuration, viaDefaultIndex string) (record string) {
	t.Helper()
	dir := t.TempDir()
	record = filepath.Join(dir, "record.txt")
	state := filepath.Join(dir, "version.txt")
	require.NoError(t, os.WriteFile(state, []byte(startVersion), 0o600))
	writeFakeExecutable(t, dir, "python", `#!/bin/sh
if [ "$3" = "--version" ]; then echo "pip $(cat "`+state+`") from /fake/pip (python 3.12)"; exit 0; fi
if [ "$3" = "config" ]; then printf '%s\n' "$JF_TEST_PIP_CONFIG"; exit 0; fi
if [ "$3" != "install" ]; then echo "Python 3.12.0"; exit 0; fi
echo "args: $*" >> "`+record+`"
echo "PIP_NO_CACHE_DIR=$PIP_NO_CACHE_DIR TMPDIR=$TMPDIR" >> "`+record+`"
result="`+viaDefaultIndex+`"
case " $* " in *" -i "*) result="`+viaCuration+`";; esac
if [ "$result" = "fail" ]; then exit 1; fi
echo "$result" > "`+state+`"
`, "")
	return
}

func TestUpgradePipVersion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake python is a shell script")
	}
	curationUrl := "https://rt/api/curation/audit/api/pypi/repo/simple"
	pipEnv := []string{"PIP_NO_CACHE_DIR=1", "TMPDIR=/jf/temp/.jfrog-pip-tmp"}
	viaCurationArgs := "args: -m pip install --upgrade pip --no-cache-dir -i " + curationUrl
	viaDefaultIndexArgs := "args: -m pip install --upgrade pip --no-cache-dir\n"
	noCacheEnv := "PIP_NO_CACHE_DIR=1 TMPDIR=/jf/temp/.jfrog-pip-tmp"
	readRecord := func(t *testing.T, record string) string {
		recorded, err := os.ReadFile(record)
		require.NoError(t, err)
		return string(recorded)
	}

	t.Run("new enough: no upgrade", func(t *testing.T) {
		record := fakePipForUpgrade(t, "23.0.1", "26.3.1", "26.3.1")
		pipVersion, err := upgradePipVersion(curationUrl, pipEnv)
		require.NoError(t, err)
		assert.Equal(t, "23.0.1", pipVersion)
		assert.NoFileExists(t, record, "pip install must not run")
	})

	t.Run("old: upgrades via the curation URL without the pip cache", func(t *testing.T) {
		record := fakePipForUpgrade(t, "22.0.4", "26.3.1", "fail")
		pipVersion, err := upgradePipVersion(curationUrl, pipEnv)
		require.NoError(t, err)
		assert.Equal(t, "26.3.1", pipVersion, "the version is read again after the upgrade")
		recorded := readRecord(t, record)
		assert.Contains(t, recorded, viaCurationArgs)
		assert.Contains(t, recorded, noCacheEnv)
		assert.Equal(t, 1, strings.Count(recorded, "args:"), "no fallback when the curation URL works")
	})

	t.Run("curation URL fails: falls back to the default index, still without the pip cache", func(t *testing.T) {
		record := fakePipForUpgrade(t, "22.0.4", "fail", "26.3.1")
		pipVersion, err := upgradePipVersion(curationUrl, pipEnv)
		require.NoError(t, err)
		assert.Equal(t, "26.3.1", pipVersion)
		recorded := readRecord(t, record)
		assert.Contains(t, recorded, viaCurationArgs)
		assert.Contains(t, recorded, viaDefaultIndexArgs)
		assert.Equal(t, 2, strings.Count(recorded, noCacheEnv), "both attempts run without the pip cache")
	})

	t.Run("curation URL leaves pip old: falls back to the default index", func(t *testing.T) {
		record := fakePipForUpgrade(t, "22.0.4", "22.1.2", "26.3.1")
		pipVersion, err := upgradePipVersion(curationUrl, pipEnv)
		require.NoError(t, err)
		assert.Equal(t, "26.3.1", pipVersion)
		assert.Contains(t, readRecord(t, record), viaDefaultIndexArgs)
	})

	t.Run("both fail: returns the error", func(t *testing.T) {
		record := fakePipForUpgrade(t, "22.0.4", "fail", "fail")
		_, err := upgradePipVersion(curationUrl, pipEnv)
		assert.Error(t, err)
		assert.Equal(t, 2, strings.Count(readRecord(t, record), "args:"))
	})

	t.Run("pip config installs outside the venv: no upgrade", func(t *testing.T) {
		for _, config := range []string{"install.target='/user/target'", "global.prefix='/user/prefix'", "install.root='/user/root'", "install.user='true'"} {
			t.Setenv("JF_TEST_PIP_CONFIG", "global.timeout='60'\n"+config)
			record := fakePipForUpgrade(t, "22.2", "26.3.1", "26.3.1")
			pipVersion, err := upgradePipVersion(curationUrl, pipEnv)
			require.NoError(t, err, config)
			assert.Equal(t, "22.2", pipVersion, config)
			assert.NoFileExists(t, record, "pip install must not run with %s", config)
			assert.NoError(t, validateMinimumPipVersion(pipVersion), "pip 22.2 can still scan")
		}
	})

	t.Run("pip config sets user=false: upgrades", func(t *testing.T) {
		t.Setenv("JF_TEST_PIP_CONFIG", "install.user='false'")
		record := fakePipForUpgrade(t, "22.0.4", "26.3.1", "26.3.1")
		pipVersion, err := upgradePipVersion(curationUrl, pipEnv)
		require.NoError(t, err)
		assert.Equal(t, "26.3.1", pipVersion)
		assert.Contains(t, readRecord(t, record), viaCurationArgs)
	})

	t.Run("no curation URL: one upgrade from the default index", func(t *testing.T) {
		record := fakePipForUpgrade(t, "22.0.4", "fail", "22.0.4")
		pipVersion, err := upgradePipVersion("", pipEnv)
		require.NoError(t, err)
		assert.Equal(t, "22.0.4", pipVersion)
		assert.Equal(t, 1, strings.Count(readRecord(t, record), "args:"))
		assert.Error(t, validateMinimumPipVersion(pipVersion), "the scan then stops with a clear error")
	})
}

func TestFindPipInstallLocationKey(t *testing.T) {
	tests := []struct {
		name, configList, expected string
	}{
		{"empty", "", ""},
		{"unrelated keys", "global.timeout='60'\nglobal.index-url='https://index'\n:env:.config-file='/etc/pip.conf'", ""},
		{"install target", "global.timeout='60'\ninstall.target='/user/target'", "install.target"},
		{"global prefix", "global.prefix='/user/prefix'", "global.prefix"},
		{"root", "install.root='/user/root'", "install.root"},
		{"user true", "install.user='true'", "install.user"},
		{"user yes", "global.user='yes'", "global.user"},
		{"user false", "install.user='false'", ""},
		{"user 0", "install.user='0'", ""},
		{"similar names", "install.target-dir='x'\ninstall.no-user='true'", ""},
		{"pip warnings around", "WARNING: something\ninstall.target='/t'\n", "install.target"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, findPipInstallLocationKey(test.configList))
		})
	}
}

func TestPipConfigInstallLocationKeyWithRealPip(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the python shim is a shell script")
	}
	pythonPath, _ := pythonutils.GetPython3Executable(true)
	writeFakeExecutable(t, t.TempDir(), "python", "#!/bin/sh\nexec \""+pythonPath+"\" \"$@\"\n", "")
	pipConf := filepath.Join(t.TempDir(), "pip.conf")
	t.Setenv("PIP_CONFIG_FILE", pipConf)
	pipEnv := []string{"PIP_NO_CACHE_DIR=1"}

	require.NoError(t, os.WriteFile(pipConf, []byte("[global]\ntimeout = 60\n"), 0o600))
	assert.Empty(t, pipConfigInstallLocationKey(pipEnv))

	require.NoError(t, os.WriteFile(pipConf, []byte("[global]\ntimeout = 60\n[install]\ntarget = "+t.TempDir()+"\n"), 0o600))
	assert.Equal(t, "install.target", pipConfigInstallLocationKey(pipEnv))

	t.Setenv("PIP_TARGET", t.TempDir())
	require.NoError(t, os.WriteFile(pipConf, []byte("[global]\ntimeout = 60\n"), 0o600))
	assert.Empty(t, pipConfigInstallLocationKey(pipEnv), "PIP_TARGET is removed from curation pip commands, so it doesn't count")
}

func TestRemovePythonTempDirWithReadOnlyFolders(t *testing.T) {
	tempDir := t.TempDir()
	dir := filepath.Join(tempDir, "jfrog.cli.temp")
	readOnlyDir := filepath.Join(dir, "virtualenv-app-data", "wheel", "image", "pip")
	require.NoError(t, os.MkdirAll(readOnlyDir, 0o700))
	readOnlyFile := filepath.Join(readOnlyDir, "RECORD")
	require.NoError(t, os.WriteFile(readOnlyFile, []byte("data"), 0o600))
	require.NoError(t, os.Chmod(readOnlyFile, 0o400))
	require.NoError(t, os.Chmod(readOnlyDir, 0o500))
	outsideFile := filepath.Join(tempDir, "outside.txt")
	require.NoError(t, os.WriteFile(outsideFile, []byte("data"), 0o600))
	require.NoError(t, os.Chmod(outsideFile, 0o400))
	if runtime.GOOS != "windows" {
		require.NoError(t, os.Symlink(outsideFile, filepath.Join(dir, "link")))
	}
	t.Cleanup(func() { makeTreeWritable(tempDir) })

	assert.NoError(t, removePythonTempDir(dir))
	assert.NoDirExists(t, dir)
	outsideInfo, err := os.Stat(outsideFile)
	require.NoError(t, err)
	assert.Zero(t, outsideInfo.Mode().Perm()&0o200, "files outside the temp dir aren't changed through links")
}

func TestRemoveDirAfterInterruptWithReadOnlyFolders(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "jfrog.cli.temp")
	readOnlyDir := filepath.Join(dir, "virtualenv-app-data", "pip")
	require.NoError(t, os.MkdirAll(readOnlyDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(readOnlyDir, "RECORD"), []byte("data"), 0o400))
	require.NoError(t, os.Chmod(readOnlyDir, 0o500))
	t.Cleanup(func() { makeTreeWritable(dir) })

	removeDirAfterInterrupt(dir)
	assert.NoDirExists(t, dir)
}

func TestWithoutPipInstallLocationEnv(t *testing.T) {
	env := []string{"PATH=/bin", "PIP_TARGET=/user/target", "PIP_PREFIX=/user/prefix", "pip_root=/user/root", "PIP_USER=1", "PIP_INDEX_URL=https://index", "PIP_TARGETX=kept"}
	assert.Equal(t, []string{"PATH=/bin", "PIP_INDEX_URL=https://index", "PIP_TARGETX=kept"}, withoutPipInstallLocationEnv(env))
	assert.Len(t, env, 7, "the input isn't changed")
}

func TestExecuteCommandWithEnvDropsPipInstallLocation(t *testing.T) {
	// With extra env (curation), the user's PIP_TARGET doesn't reach pip, so nothing is installed into the user's folder.
	t.Setenv("PIP_TARGET", filepath.Join(t.TempDir(), "user-target"))
	pythonPath, windowsPyArg := pythonutils.GetPython3Executable(true)
	args := []string{"-c", "import os; print('target=' + os.environ.get('PIP_TARGET', '') + ' extra=' + os.environ.get('JF_TEST_EXTRA', ''))"}
	if windowsPyArg != "" {
		args = append([]string{windowsPyArg}, args...)
	}
	output, err := executeCommandWithEnv([]string{"JF_TEST_EXTRA=1"}, pythonPath, args...)
	require.NoError(t, err)
	assert.Equal(t, "target= extra=1", strings.TrimSpace(output))
}
