package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/CycloneDX/cyclonedx-go"
	commonCommands "github.com/jfrog/jfrog-cli-core/v2/common/commands"
	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-core/v2/utils/coreutils"
	corexray "github.com/jfrog/jfrog-cli-core/v2/utils/xray"
	"github.com/jfrog/jfrog-cli-security/sca/bom/buildinfo"
	"github.com/jfrog/jfrog-cli-security/sca/scan/scangraph"
	configTests "github.com/jfrog/jfrog-cli-security/tests"
	securityTestUtils "github.com/jfrog/jfrog-cli-security/tests/utils"
	clientTests "github.com/jfrog/jfrog-client-go/utils/tests"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jfrog/jfrog-cli-security/policy/enforcer"
	"github.com/jfrog/jfrog-cli-security/policy/local"
	"github.com/jfrog/jfrog-cli-security/sca/bom/xrayplugin"
	"github.com/jfrog/jfrog-cli-security/tests/validations"
	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-cli-security/utils/results"
	"github.com/jfrog/jfrog-cli-security/utils/results/conversion"
	"github.com/jfrog/jfrog-cli-security/utils/techutils"
	"github.com/jfrog/jfrog-cli-security/utils/xsc"

	"github.com/jfrog/jfrog-cli-core/v2/common/format"
	coreTests "github.com/jfrog/jfrog-cli-core/v2/utils/tests"

	"github.com/jfrog/jfrog-client-go/utils/io/fileutils"
	"github.com/jfrog/jfrog-client-go/utils/log"
	"github.com/jfrog/jfrog-client-go/xray"
	xrayServices "github.com/jfrog/jfrog-client-go/xray/services"
	xrayApi "github.com/jfrog/jfrog-client-go/xray/services/utils"
	"github.com/jfrog/jfrog-client-go/xsc/services"
)

func TestDetectScansToPerform(t *testing.T) {

	dir, cleanUp := createTestDir(t)

	tests := []struct {
		name     string
		wd       string
		params   func() *AuditParams
		expected []*results.TargetResults
	}{
		{
			name: "Test specific technologies",
			wd:   dir,
			params: func() *AuditParams {
				param := NewAuditParams().SetWorkingDirs([]string{dir})
				param.SetTechnologies([]string{"maven", "npm", "go"}).SetIsRecursiveScan(true)
				return param
			},
			expected: []*results.TargetResults{
				{
					// We requested specific technologies, Nuget is not in the list but we want to run JAS on it
					ScanTarget: results.ScanTarget{
						Target:       filepath.Join(dir, "Nuget"),
						Technologies: []techutils.Technology{techutils.NoTech},
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
				},
				{
					ScanTarget: results.ScanTarget{
						Technologies: []techutils.Technology{techutils.Go},
						Target:       filepath.Join(dir, "dir", "go"),
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
					ScaResults: &results.ScaScanResults{
						Descriptors: []string{filepath.Join(dir, "dir", "go", "go.mod")},
					},
				},
				{
					ScanTarget: results.ScanTarget{
						Technologies: []techutils.Technology{techutils.Maven},
						Target:       filepath.Join(dir, "dir", "maven"),
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
					ScaResults: &results.ScaScanResults{
						Descriptors: []string{
							filepath.Join(dir, "dir", "maven", "maven-sub", "pom.xml"),
							filepath.Join(dir, "dir", "maven", "maven-sub2", "pom.xml"),
							filepath.Join(dir, "dir", "maven", "pom.xml"),
						},
					},
				},
				{
					ScanTarget: results.ScanTarget{
						Technologies: []techutils.Technology{techutils.Npm},
						Target:       filepath.Join(dir, "dir", "npm"),
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
					ScaResults: &results.ScaScanResults{
						Descriptors: []string{filepath.Join(dir, "dir", "npm", "package.json")},
					},
				},
				{
					// We requested specific technologies, yarn is not in the list but we want to run JAS on it
					ScanTarget: results.ScanTarget{
						Target:       filepath.Join(dir, "yarn"),
						Technologies: []techutils.Technology{techutils.NoTech},
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
				},
			},
		},
		{
			name: "Test all",
			wd:   dir,
			params: func() *AuditParams {
				param := NewAuditParams().SetWorkingDirs([]string{dir})
				param.SetIsRecursiveScan(true)
				return param
			},
			expected: []*results.TargetResults{
				{
					ScanTarget: results.ScanTarget{
						Technologies: []techutils.Technology{techutils.Nuget},
						Target:       filepath.Join(dir, "Nuget"),
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
					ScaResults: &results.ScaScanResults{
						Descriptors: []string{filepath.Join(dir, "Nuget", "Nuget-sub", "project.csproj"), filepath.Join(dir, "Nuget", "project.sln")},
					},
				},
				{
					ScanTarget: results.ScanTarget{
						Technologies: []techutils.Technology{techutils.Go},
						Target:       filepath.Join(dir, "dir", "go"),
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
					ScaResults: &results.ScaScanResults{
						Descriptors: []string{filepath.Join(dir, "dir", "go", "go.mod")},
					},
				},
				{
					ScanTarget: results.ScanTarget{
						Technologies: []techutils.Technology{techutils.Maven},
						Target:       filepath.Join(dir, "dir", "maven"),
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
					ScaResults: &results.ScaScanResults{
						Descriptors: []string{
							filepath.Join(dir, "dir", "maven", "maven-sub", "pom.xml"),
							filepath.Join(dir, "dir", "maven", "maven-sub2", "pom.xml"),
							filepath.Join(dir, "dir", "maven", "pom.xml"),
						},
					},
				},
				{
					ScanTarget: results.ScanTarget{
						Technologies: []techutils.Technology{techutils.Npm},
						Target:       filepath.Join(dir, "dir", "npm"),
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
					ScaResults: &results.ScaScanResults{
						Descriptors: []string{filepath.Join(dir, "dir", "npm", "package.json")},
					},
				},
				{
					ScanTarget: results.ScanTarget{
						Technologies: []techutils.Technology{techutils.Yarn},
						Target:       filepath.Join(dir, "yarn"),
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
					ScaResults: &results.ScaScanResults{
						Descriptors: []string{filepath.Join(dir, "yarn", "package.json")},
					},
				},
				{
					ScanTarget: results.ScanTarget{
						Technologies: []techutils.Technology{techutils.Pip},
						Target:       filepath.Join(dir, "yarn", "Pip"),
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
					ScaResults: &results.ScaScanResults{
						Descriptors: []string{filepath.Join(dir, "yarn", "Pip", "requirements.txt")},
					},
				},
				{
					ScanTarget: results.ScanTarget{
						Technologies: []techutils.Technology{techutils.Pipenv},
						Target:       filepath.Join(dir, "yarn", "Pipenv"),
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
					ScaResults: &results.ScaScanResults{
						Descriptors: []string{filepath.Join(dir, "yarn", "Pipenv", "Pipfile")},
					},
				},
			},
		},
		{
			name: "Non-recursive scan on directory with descriptor at top level",
			wd:   dir,
			params: func() *AuditParams {
				param := NewAuditParams().SetWorkingDirs([]string{filepath.Join(dir, "dir", "npm")})
				param.SetIsRecursiveScan(false)
				return param
			},
			expected: []*results.TargetResults{
				{
					ScanTarget: results.ScanTarget{
						Technologies: []techutils.Technology{techutils.Npm},
						Target:       filepath.Join(dir, "dir", "npm"),
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
					ScaResults: &results.ScaScanResults{
						Descriptors: []string{filepath.Join(dir, "dir", "npm", "package.json")},
					},
				},
			},
		},
		{
			name: "Single technology (npm only)",
			wd:   dir,
			params: func() *AuditParams {
				param := NewAuditParams().SetWorkingDirs([]string{dir})
				param.SetTechnologies([]string{"npm"}).SetIsRecursiveScan(true)
				return param
			},
			expected: []*results.TargetResults{
				{
					ScanTarget: results.ScanTarget{
						Technologies: []techutils.Technology{techutils.Npm},
						Target:       filepath.Join(dir, "dir", "npm"),
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
					ScaResults: &results.ScaScanResults{
						Descriptors: []string{filepath.Join(dir, "dir", "npm", "package.json")},
					},
				},
				{
					// Requested tech npm had no other descriptors at root; add JAS-only target for requested directory
					ScanTarget: results.ScanTarget{
						Target:       dir,
						Technologies: []techutils.Technology{techutils.NoTech},
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
				},
			},
		},
		{
			name: "Multiple working dirs (subset - dir and yarn only, no Nuget)",
			wd:   dir,
			params: func() *AuditParams {
				param := NewAuditParams().SetWorkingDirs([]string{filepath.Join(dir, "dir"), filepath.Join(dir, "yarn")})
				param.SetIsRecursiveScan(true)
				return param
			},
			expected: []*results.TargetResults{
				{
					ScanTarget: results.ScanTarget{
						Technologies: []techutils.Technology{techutils.Go},
						Target:       filepath.Join(dir, "dir", "go"),
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
					ScaResults: &results.ScaScanResults{
						Descriptors: []string{filepath.Join(dir, "dir", "go", "go.mod")},
					},
				},
				{
					ScanTarget: results.ScanTarget{
						Technologies: []techutils.Technology{techutils.Maven},
						Target:       filepath.Join(dir, "dir", "maven"),
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
					ScaResults: &results.ScaScanResults{
						Descriptors: []string{
							filepath.Join(dir, "dir", "maven", "maven-sub", "pom.xml"),
							filepath.Join(dir, "dir", "maven", "maven-sub2", "pom.xml"),
							filepath.Join(dir, "dir", "maven", "pom.xml"),
						},
					},
				},
				{
					ScanTarget: results.ScanTarget{
						Technologies: []techutils.Technology{techutils.Npm},
						Target:       filepath.Join(dir, "dir", "npm"),
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
					ScaResults: &results.ScaScanResults{
						Descriptors: []string{filepath.Join(dir, "dir", "npm", "package.json")},
					},
				},
				{
					ScanTarget: results.ScanTarget{
						Technologies: []techutils.Technology{techutils.Pip},
						Target:       filepath.Join(dir, "yarn", "Pip"),
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
					ScaResults: &results.ScaScanResults{
						Descriptors: []string{filepath.Join(dir, "yarn", "Pip", "requirements.txt")},
					},
				},
				{
					ScanTarget: results.ScanTarget{
						Technologies: []techutils.Technology{techutils.Pipenv},
						Target:       filepath.Join(dir, "yarn", "Pipenv"),
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
					ScaResults: &results.ScaScanResults{
						Descriptors: []string{filepath.Join(dir, "yarn", "Pipenv", "Pipfile")},
					},
				},
				{
					ScanTarget: results.ScanTarget{
						Technologies: []techutils.Technology{techutils.Yarn},
						Target:       filepath.Join(dir, "yarn"),
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
					ScaResults: &results.ScaScanResults{
						Descriptors: []string{filepath.Join(dir, "yarn", "package.json")},
					},
				},
			},
		},
		{
			name: "Single technology (maven only)",
			wd:   dir,
			params: func() *AuditParams {
				param := NewAuditParams().SetWorkingDirs([]string{filepath.Join(dir, "dir", "maven")})
				param.SetIsRecursiveScan(true)
				return param
			},
			expected: []*results.TargetResults{
				{
					ScanTarget: results.ScanTarget{
						Technologies: []techutils.Technology{techutils.Maven},
						Target:       filepath.Join(dir, "dir", "maven"),
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
					ScaResults: &results.ScaScanResults{
						Descriptors: []string{
							filepath.Join(dir, "dir", "maven", "maven-sub", "pom.xml"),
							filepath.Join(dir, "dir", "maven", "maven-sub2", "pom.xml"),
							filepath.Join(dir, "dir", "maven", "pom.xml"),
						},
					},
				},
			},
		},
		{
			name: "Non-recursive on go directory",
			wd:   dir,
			params: func() *AuditParams {
				param := NewAuditParams().SetWorkingDirs([]string{filepath.Join(dir, "dir", "go")})
				param.SetIsRecursiveScan(false)
				return param
			},
			expected: []*results.TargetResults{
				{
					ScanTarget: results.ScanTarget{
						Technologies: []techutils.Technology{techutils.Go},
						Target:       filepath.Join(dir, "dir", "go"),
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
					ScaResults: &results.ScaScanResults{
						Descriptors: []string{filepath.Join(dir, "dir", "go", "go.mod")},
					},
				},
			},
		},
		{
			name: "Single target with one working dir (npm)",
			wd:   dir,
			params: func() *AuditParams {
				param := NewAuditParams().
					SetWorkingDirs([]string{filepath.Join(dir, "dir", "npm")}).
					SetBomGenerator(xrayplugin.NewXrayLibBomGenerator())
				param.SetIsRecursiveScan(false)
				return param
			},
			expected: []*results.TargetResults{
				{
					ScanTarget: results.ScanTarget{
						Target:       dir,
						Include:      []string{filepath.Join(dir, "dir", "npm")},
						Technologies: []techutils.Technology{techutils.Npm},
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
				},
			},
		},
		{
			name: "Single target with one working dir (maven)",
			wd:   dir,
			params: func() *AuditParams {
				param := NewAuditParams().SetWorkingDirs([]string{filepath.Join(dir, "dir", "maven")})
				return param
			},
			expected: []*results.TargetResults{
				{
					ScanTarget: results.ScanTarget{
						Target:       filepath.Join(dir, "dir", "maven"),
						Technologies: []techutils.Technology{techutils.Maven},
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
					ScaResults: &results.ScaScanResults{
						Descriptors: []string{filepath.Join(dir, "dir", "maven", "pom.xml")},
					},
				},
			},
		},
		{
			name: "Single target root directory with one include directory (maven) - new flow",
			wd:   dir,
			params: func() *AuditParams {
				param := NewAuditParams().
					SetWorkingDirs([]string{filepath.Join(dir, "dir", "maven")}).
					SetBomGenerator(xrayplugin.NewXrayLibBomGenerator())
				return param
			},
			expected: []*results.TargetResults{
				{
					ScanTarget: results.ScanTarget{
						Target:       dir,
						Include:      []string{filepath.Join(dir, "dir", "maven")},
						Technologies: []techutils.Technology{techutils.Maven},
					},
					JasResults: &results.JasScansResults{JasVulnerabilities: results.JasScanResults{}, JasViolations: results.JasScanResults{}},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.wd != "" {
				defer securityTestUtils.ChangeWDWithCallback(t, test.wd)()
			}
			results := results.NewCommandResults(utils.SourceCode).SetEntitledForJas(true).SetSecretValidation(true)
			detectScanTargets(results, test.params())
			if assert.Len(t, results.Targets, len(test.expected)) {
				sort.Slice(results.Targets, func(i, j int) bool {
					return results.Targets[i].Target < results.Targets[j].Target
				})
				sort.Slice(test.expected, func(i, j int) bool {
					return test.expected[i].Target < test.expected[j].Target
				})
				for i := range results.Targets {
					if results.Targets[i].ScaResults != nil {
						sort.Strings(results.Targets[i].ScaResults.Descriptors)
					}
					if test.expected[i].ScaResults != nil {
						sort.Strings(test.expected[i].ScaResults.Descriptors)
					}
					// Normalize for comparison: DeprecatedAppsConfigModule varies by working dir and is not under test
					results.Targets[i].DeprecatedAppsConfigModule = nil
					// Normalize single-target expected to actual cwd (path can differ e.g. /var vs /private/var on macOS)
					if len(results.Targets) == 1 && len(results.Targets[i].Include) > 0 {
						test.expected[i].Target = results.Targets[i].Target
						test.expected[i].Include = results.Targets[i].Include
					}
				}
			}
			assert.ElementsMatch(t, test.expected, results.Targets)
		})
	}

	cleanUp()
}

// Old flow with JAS-only (no SCA) leaves IsRecursiveScan false. Directories without
// technologies must still become scan targets so secrets/IaC/SAST can run.
func TestDetectScanTargetsOldFlowJasOnlyNoTechnologies(t *testing.T) {
	baseDir, err := fileutils.CreateTempDir()
	assert.NoError(t, err)
	defer func() {
		assert.NoError(t, fileutils.RemoveTempDir(baseDir))
	}()

	cwdDir := filepath.Join(baseDir, "cwd")
	emptyDir1 := filepath.Join(baseDir, "wd1")
	emptyDir2 := filepath.Join(baseDir, "wd2")
	npmDir := filepath.Join(baseDir, "npm-wd")
	assert.NoError(t, os.MkdirAll(cwdDir, 0o755))
	assert.NoError(t, os.MkdirAll(emptyDir1, 0o755))
	assert.NoError(t, os.MkdirAll(emptyDir2, 0o755))
	assert.NoError(t, os.MkdirAll(npmDir, 0o755))
	createEmptyFile(t, filepath.Join(npmDir, "package.json"))
	defer securityTestUtils.ChangeWDWithCallback(t, cwdDir)()
	resolvedCwdDir, err := coreutils.GetWorkingDirectory()
	assert.NoError(t, err)

	tests := []struct {
		name        string
		workingDirs []string
		wantTargets []string
	}{
		{
			name:        "current directory when no working dirs are passed",
			wantTargets: []string{resolvedCwdDir},
		},
		{
			name:        "single working dir",
			workingDirs: []string{emptyDir1},
			wantTargets: []string{emptyDir1},
		},
		{
			name:        "multiple working dirs (mono-repo)",
			workingDirs: []string{emptyDir1, emptyDir2},
			wantTargets: []string{emptyDir1, emptyDir2},
		},
		{
			name:        "mixed tech and no-tech working dirs",
			workingDirs: []string{npmDir, emptyDir1},
			wantTargets: []string{npmDir, emptyDir1},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmdRes := results.NewCommandResults(utils.SourceCode).SetEntitledForJas(true).SetSecretValidation(true)
			params := NewAuditParams()
			if tt.workingDirs != nil {
				params.SetWorkingDirs(tt.workingDirs)
			}
			// Mimic GetTargetsInfo for jf audit --secrets: SCA not requested => non-recursive.
			params.SetIsRecursiveScan(false)
			params.SetBomGenerator(buildinfo.NewBuildInfoBomGenerator())

			detectScanTargets(cmdRes, params)

			got := make([]string, 0, len(cmdRes.Targets))
			for _, target := range cmdRes.Targets {
				got = append(got, target.Target)
			}
			assert.ElementsMatch(t, tt.wantTargets, got)
		})
	}
}

func TestDetectScanTargetsKeepsProjectUnderMatchingAncestor(t *testing.T) {
	baseDir, cleanUp := createTestDir(t)
	defer cleanUp()

	projectDir := filepath.Join(baseDir, "attestation", "myproject")
	assert.NoError(t, os.MkdirAll(projectDir, 0o755))
	createEmptyFile(t, filepath.Join(projectDir, "package.json"))
	defer securityTestUtils.ChangeWDWithCallback(t, projectDir)()

	cmdRes := results.NewCommandResults(utils.SourceCode).SetEntitledForJas(true).SetSecretValidation(true)
	params := NewAuditParams()
	params.SetExclusions([]string{"*test*"})

	detectScanTargets(cmdRes, params)
	require.NotEmpty(t, cmdRes.Targets)
	resolvedProjectDir, err := filepath.EvalSymlinks(projectDir)
	require.NoError(t, err)
	assert.Equal(t, resolvedProjectDir, cmdRes.Targets[0].Target)
}

func TestDetectScanTargetsNewFlowKeepsProjectUnderMatchingAncestor(t *testing.T) {
	baseDir, cleanUp := createTestDir(t)
	defer cleanUp()

	projectDir := filepath.Join(baseDir, "attestation", "myproject")
	assert.NoError(t, os.MkdirAll(projectDir, 0o755))
	createEmptyFile(t, filepath.Join(projectDir, "package.json"))
	defer securityTestUtils.ChangeWDWithCallback(t, projectDir)()

	cmdRes := results.NewCommandResults(utils.SourceCode).SetEntitledForJas(true).SetSecretValidation(true)
	params := NewAuditParams()
	params.SetBomGenerator(xrayplugin.NewXrayLibBomGenerator())
	params.SetExclusions([]string{"*test*"})

	detectScanTargets(cmdRes, params)
	require.NotEmpty(t, cmdRes.Targets)
	resolvedProjectDir, err := filepath.EvalSymlinks(projectDir)
	require.NoError(t, err)
	assert.Equal(t, resolvedProjectDir, cmdRes.Targets[0].Target)
}

func TestDetectScanTargetsNewFlowKeepsProjectNamedLikeExclusion(t *testing.T) {
	baseDir, cleanUp := createTestDir(t)
	defer cleanUp()

	projectDir := filepath.Join(baseDir, "my-test-project")
	assert.NoError(t, os.MkdirAll(projectDir, 0o755))
	createEmptyFile(t, filepath.Join(projectDir, "package.json"))
	defer securityTestUtils.ChangeWDWithCallback(t, projectDir)()

	cmdRes := results.NewCommandResults(utils.SourceCode).SetEntitledForJas(true).SetSecretValidation(true)
	params := NewAuditParams()
	params.SetBomGenerator(xrayplugin.NewXrayLibBomGenerator())
	params.SetExclusions([]string{"*test*"})

	detectScanTargets(cmdRes, params)
	require.NotEmpty(t, cmdRes.Targets)
	resolvedProjectDir, err := filepath.EvalSymlinks(projectDir)
	require.NoError(t, err)
	assert.Equal(t, resolvedProjectDir, cmdRes.Targets[0].Target)
}

func TestNewFlowProfileDiscardsCliExclusions(t *testing.T) {
	baseDir, cleanUp := createTestDir(t)
	defer cleanUp()
	projectDir := filepath.Join(baseDir, "project")
	assert.NoError(t, os.MkdirAll(projectDir, 0o755))
	defer securityTestUtils.ChangeWDWithCallback(t, projectDir)()

	profile := &services.ConfigProfile{
		ProfileName: "profile",
		Modules: []services.Module{{
			PathFromRoot:    ".",
			ExcludePatterns: []string{"vendor"},
		}},
	}
	tests := []struct {
		name       string
		exclusions []string
		wantLog    bool
	}{
		{name: "custom flag is logged as discarded", exclusions: []string{"tools/teleport/examples/*"}, wantLog: true},
		{name: "default flag is not logged", exclusions: utils.DefaultScaExcludePatterns, wantLog: false},
		{name: "empty flag is not logged", exclusions: nil, wantLog: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			origLogger := log.Logger
			log.SetLogger(log.NewLogger(log.DEBUG, &buf))
			defer log.SetLogger(origLogger)

			cmdRes := results.NewCommandResults(utils.SourceCode).SetEntitledForJas(true)
			params := NewAuditParams()
			params.SetBomGenerator(xrayplugin.NewXrayLibBomGenerator())
			params.SetConfigProfile(profile)
			params.SetExclusions(tt.exclusions)
			detectScanTargets(cmdRes, params)

			require.Len(t, cmdRes.Targets, 1)
			assert.Equal(t, []string{"vendor"}, cmdRes.Targets[0].Exclude)
			if tt.wantLog {
				assert.Contains(t, buf.String(), "tools/teleport/examples/*")
				assert.Contains(t, buf.String(), "discard")
			} else {
				assert.NotContains(t, buf.String(), "discard")
			}
		})
	}
}

func TestDetectScanTargetsKeepsProjectNamedLikeExclusion(t *testing.T) {
	baseDir, cleanUp := createTestDir(t)
	defer cleanUp()

	projectDir := filepath.Join(baseDir, "my-test-project")
	assert.NoError(t, os.MkdirAll(projectDir, 0o755))
	createEmptyFile(t, filepath.Join(projectDir, "package.json"))
	defer securityTestUtils.ChangeWDWithCallback(t, projectDir)()

	cmdRes := results.NewCommandResults(utils.SourceCode).SetEntitledForJas(true).SetSecretValidation(true)
	params := NewAuditParams()
	params.SetExclusions([]string{"*test*"})

	detectScanTargets(cmdRes, params)
	require.NotEmpty(t, cmdRes.Targets)
	resolvedProjectDir, err := filepath.EvalSymlinks(projectDir)
	require.NoError(t, err)
	assert.Equal(t, resolvedProjectDir, cmdRes.Targets[0].Target)
}

func TestDetectScanTargetsKeepsExplicitWorkingDirNamedLikeExclusion(t *testing.T) {
	baseDir, cleanUp := createTestDir(t)
	defer cleanUp()

	projectDir := filepath.Join(baseDir, "cli_exclude_workdir_only_audit")
	assert.NoError(t, os.MkdirAll(projectDir, 0o755))
	createEmptyFile(t, filepath.Join(projectDir, "package.json"))

	defer securityTestUtils.ChangeWDWithCallback(t, baseDir)()

	cmdRes := results.NewCommandResults(utils.SourceCode).SetEntitledForJas(true).SetSecretValidation(true)
	params := NewAuditParams()
	params.SetWorkingDirs([]string{projectDir})
	params.SetIsRecursiveScan(false)
	params.SetExclusions([]string{"*cli_exclude_workdir_only_audit*"})

	detectScanTargets(cmdRes, params)
	require.NotEmpty(t, cmdRes.Targets)
	assert.Equal(t, projectDir, cmdRes.Targets[0].Target)
}

func TestDetectScanTargetsNewFlowKeepsWorkingDirNamedLikeExclusion(t *testing.T) {
	baseDir, cleanUp := createTestDir(t)
	defer cleanUp()
	resolvedBase, err := filepath.EvalSymlinks(baseDir)
	require.NoError(t, err)

	projectDir := filepath.Join(resolvedBase, "my-test-proj")
	assert.NoError(t, os.MkdirAll(projectDir, 0o755))
	createEmptyFile(t, filepath.Join(projectDir, "package.json"))

	defer securityTestUtils.ChangeWDWithCallback(t, resolvedBase)()

	cmdRes := results.NewCommandResults(utils.SourceCode).SetEntitledForJas(true).SetSecretValidation(true)
	params := NewAuditParams()
	params.SetBomGenerator(xrayplugin.NewXrayLibBomGenerator())
	params.SetWorkingDirs([]string{projectDir})
	params.SetExclusions([]string{"*test*"})

	detectScanTargets(cmdRes, params)

	require.Len(t, cmdRes.Targets, 1)
	assert.Contains(t, cmdRes.Targets[0].Include, projectDir)
	assert.Equal(t, []string{"*test*"}, cmdRes.Targets[0].Exclude)
}

func TestDetectScanTargetsDoesNotWarnWhenRootNameMatchesExclusion(t *testing.T) {
	baseDir, cleanUp := createTestDir(t)
	defer cleanUp()
	resolvedBase, err := filepath.EvalSymlinks(baseDir)
	require.NoError(t, err)

	projectDir := filepath.Join(resolvedBase, "my-test-proj")
	assert.NoError(t, os.MkdirAll(projectDir, 0o755))
	createEmptyFile(t, filepath.Join(projectDir, "package.json"))
	defer securityTestUtils.ChangeWDWithCallback(t, projectDir)()

	var buf bytes.Buffer
	origLogger := log.Logger
	log.SetLogger(log.NewLogger(log.WARN, &buf))
	defer log.SetLogger(origLogger)

	for _, newFlow := range []bool{false, true} {
		buf.Reset()
		cmdRes := results.NewCommandResults(utils.SourceCode).SetEntitledForJas(true)
		params := NewAuditParams()
		if newFlow {
			params.SetBomGenerator(xrayplugin.NewXrayLibBomGenerator())
		}
		params.SetExclusions([]string{"*test*"})
		detectScanTargets(cmdRes, params)
		require.NotEmpty(t, cmdRes.Targets)
		assert.NotContains(t, buf.String(), "matches exclusion patterns")
	}
}

func TestDetectScanTargetsNewFlowSkipsProfileIncludeNamedLikeExclusion(t *testing.T) {
	baseDir, cleanUp := createTestDir(t)
	defer cleanUp()
	resolvedBase, err := filepath.EvalSymlinks(baseDir)
	require.NoError(t, err)

	projectDir := filepath.Join(resolvedBase, "project")
	testDir := filepath.Join(projectDir, "test")
	assert.NoError(t, os.MkdirAll(testDir, 0o755))
	defer securityTestUtils.ChangeWDWithCallback(t, projectDir)()

	profile := &services.ConfigProfile{
		ProfileName: "profile",
		Modules: []services.Module{{
			PathFromRoot:    ".",
			ExcludePatterns: []string{"*test*"},
			IncludePatterns: []string{testDir},
		}},
	}
	cmdRes := results.NewCommandResults(utils.SourceCode).SetEntitledForJas(true)
	params := NewAuditParams()
	params.SetBomGenerator(xrayplugin.NewXrayLibBomGenerator())
	params.SetConfigProfile(profile)

	detectScanTargets(cmdRes, params)

	require.Len(t, cmdRes.Targets, 1)
	assert.NotContains(t, cmdRes.Targets[0].Include, testDir)
}

func TestDetectScanTargetsNewFlowSkipsProfileModuleRootNamedLikeExclusion(t *testing.T) {
	baseDir, cleanUp := createTestDir(t)
	defer cleanUp()
	resolvedBase, err := filepath.EvalSymlinks(baseDir)
	require.NoError(t, err)

	projectDir := filepath.Join(resolvedBase, "project")
	testDir := filepath.Join(projectDir, "test")
	assert.NoError(t, os.MkdirAll(testDir, 0o755))
	createEmptyFile(t, filepath.Join(testDir, "package.json"))
	defer securityTestUtils.ChangeWDWithCallback(t, projectDir)()

	profile := &services.ConfigProfile{
		ProfileName: "profile",
		Modules: []services.Module{{
			PathFromRoot:    "test",
			ExcludePatterns: []string{"*test*"},
		}},
	}
	cmdRes := results.NewCommandResults(utils.SourceCode).SetEntitledForJas(true)
	params := NewAuditParams()
	params.SetBomGenerator(xrayplugin.NewXrayLibBomGenerator())
	params.SetConfigProfile(profile)

	detectScanTargets(cmdRes, params)

	assert.Empty(t, cmdRes.Targets)
}

func TestDetectScanTargetsNewFlowWarnsWhenWorkingDirIsMissing(t *testing.T) {
	baseDir, cleanUp := createTestDir(t)
	defer cleanUp()
	resolvedBase, err := filepath.EvalSymlinks(baseDir)
	require.NoError(t, err)

	projectDir := filepath.Join(resolvedBase, "proj")
	assert.NoError(t, os.MkdirAll(projectDir, 0o755))
	missingDir := filepath.Join(resolvedBase, "missing-proj")
	defer securityTestUtils.ChangeWDWithCallback(t, resolvedBase)()

	var buf bytes.Buffer
	origLogger := log.Logger
	log.SetLogger(log.NewLogger(log.WARN, &buf))
	defer log.SetLogger(origLogger)

	cmdRes := results.NewCommandResults(utils.SourceCode).SetEntitledForJas(true)
	params := NewAuditParams()
	params.SetBomGenerator(xrayplugin.NewXrayLibBomGenerator())
	params.SetWorkingDirs([]string{projectDir, missingDir})

	detectScanTargets(cmdRes, params)

	require.Len(t, cmdRes.Targets, 1)
	assert.Contains(t, cmdRes.Targets[0].Include, projectDir)
	assert.NotContains(t, cmdRes.Targets[0].Include, missingDir)
	assert.Contains(t, buf.String(), "missing-proj")
}

func TestDetectScanTargetsNewFlowExpandsWildcardWorkingDir(t *testing.T) {
	baseDir, cleanUp := createTestDir(t)
	defer cleanUp()
	resolvedBase, err := filepath.EvalSymlinks(baseDir)
	require.NoError(t, err)

	apiDir := filepath.Join(resolvedBase, "src", "api")
	webDir := filepath.Join(resolvedBase, "src", "web")
	assert.NoError(t, os.MkdirAll(apiDir, 0o755))
	assert.NoError(t, os.MkdirAll(webDir, 0o755))
	defer securityTestUtils.ChangeWDWithCallback(t, resolvedBase)()

	var buf bytes.Buffer
	origLogger := log.Logger
	log.SetLogger(log.NewLogger(log.WARN, &buf))
	defer log.SetLogger(origLogger)

	cmdRes := results.NewCommandResults(utils.SourceCode).SetEntitledForJas(true)
	params := NewAuditParams()
	params.SetBomGenerator(xrayplugin.NewXrayLibBomGenerator())
	params.SetWorkingDirs([]string{filepath.Join("src", "*")})

	detectScanTargets(cmdRes, params)

	require.Len(t, cmdRes.Targets, 1)
	assert.Contains(t, cmdRes.Targets[0].Include, apiDir)
	assert.Contains(t, cmdRes.Targets[0].Include, webDir)
	assert.NotContains(t, buf.String(), "doesn't exist")
}

func TestGetTargetsInfoResolvesRelativeWorkingDirAgainstRoot(t *testing.T) {
	root, cleanRoot := createTestDir(t)
	defer cleanRoot()
	appDir := filepath.Join(root, "app")
	assert.NoError(t, os.MkdirAll(appDir, 0o755))

	otherDir, cleanOther := createTestDir(t)
	defer cleanOther()
	defer securityTestUtils.ChangeWDWithCallback(t, otherDir)()

	_, includeDirs, _, err := GetTargetsInfo([]string{"app"}, xrayplugin.NewXrayLibBomGenerator(), nil, false, root)
	require.NoError(t, err)
	require.Len(t, includeDirs, 1)
	got, err := filepath.EvalSymlinks(includeDirs[0])
	require.NoError(t, err)
	want, err := filepath.EvalSymlinks(appDir)
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

func TestGetTargetsInfoKeepsAbsoluteWorkingDir(t *testing.T) {
	root, cleanRoot := createTestDir(t)
	defer cleanRoot()
	otherDir, cleanOther := createTestDir(t)
	defer cleanOther()
	appDir := filepath.Join(otherDir, "app")
	assert.NoError(t, os.MkdirAll(appDir, 0o755))
	defer securityTestUtils.ChangeWDWithCallback(t, root)()

	_, includeDirs, _, err := GetTargetsInfo([]string{appDir}, xrayplugin.NewXrayLibBomGenerator(), nil, false, root)
	require.NoError(t, err)
	require.Len(t, includeDirs, 1)
	got, err := filepath.EvalSymlinks(includeDirs[0])
	require.NoError(t, err)
	want, err := filepath.EvalSymlinks(appDir)
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

func TestDetectScanTargetsNewFlowResolvesRelativeWorkingDirAgainstRoot(t *testing.T) {
	root, cleanRoot := createTestDir(t)
	defer cleanRoot()
	resolvedRoot, err := filepath.EvalSymlinks(root)
	require.NoError(t, err)
	appDir := filepath.Join(resolvedRoot, "app")
	assert.NoError(t, os.MkdirAll(appDir, 0o755))

	otherDir, cleanOther := createTestDir(t)
	defer cleanOther()
	defer securityTestUtils.ChangeWDWithCallback(t, otherDir)()

	cmdRes := results.NewCommandResults(utils.SourceCode).SetEntitledForJas(true)
	params := NewAuditParams()
	params.SetBomGenerator(xrayplugin.NewXrayLibBomGenerator())
	params.SetRootDir(resolvedRoot)
	params.SetWorkingDirs([]string{"app"})

	detectScanTargets(cmdRes, params)

	require.Len(t, cmdRes.Targets, 1)
	assert.Contains(t, cmdRes.Targets[0].Include, appDir)
}

func TestDetectScanTargetsNewFlowExpandsWildcardAfterWorkingDirNormalization(t *testing.T) {
	baseDir, cleanUp := createTestDir(t)
	defer cleanUp()
	resolvedBase, err := filepath.EvalSymlinks(baseDir)
	require.NoError(t, err)

	apiDir := filepath.Join(resolvedBase, "src", "api")
	webDir := filepath.Join(resolvedBase, "src", "web")
	assert.NoError(t, os.MkdirAll(apiDir, 0o755))
	assert.NoError(t, os.MkdirAll(webDir, 0o755))
	defer securityTestUtils.ChangeWDWithCallback(t, resolvedBase)()

	_, includeDirs, _, err := GetTargetsInfo([]string{filepath.Join("src", "*")}, xrayplugin.NewXrayLibBomGenerator(), nil, false, "")
	require.NoError(t, err)

	cmdRes := results.NewCommandResults(utils.SourceCode).SetEntitledForJas(true)
	params := NewAuditParams()
	params.SetBomGenerator(xrayplugin.NewXrayLibBomGenerator())
	params.SetWorkingDirs(includeDirs)

	detectScanTargets(cmdRes, params)

	require.Len(t, cmdRes.Targets, 1)
	assert.Contains(t, cmdRes.Targets[0].Include, apiDir)
	assert.Contains(t, cmdRes.Targets[0].Include, webDir)
}

func TestDetectScanTargetsNewFlowOmitsTargetWhenAllWorkingDirsMissing(t *testing.T) {
	baseDir, cleanUp := createTestDir(t)
	defer cleanUp()
	resolvedBase, err := filepath.EvalSymlinks(baseDir)
	require.NoError(t, err)
	defer securityTestUtils.ChangeWDWithCallback(t, resolvedBase)()

	var buf bytes.Buffer
	origLogger := log.Logger
	log.SetLogger(log.NewLogger(log.WARN, &buf))
	defer log.SetLogger(origLogger)

	cmdRes := results.NewCommandResults(utils.SourceCode).SetEntitledForJas(true)
	params := NewAuditParams()
	params.SetBomGenerator(xrayplugin.NewXrayLibBomGenerator())
	params.SetWorkingDirs([]string{
		filepath.Join(resolvedBase, "missing-a"),
		filepath.Join(resolvedBase, "missing-b"),
	})

	detectScanTargets(cmdRes, params)

	assert.Empty(t, cmdRes.Targets)
	assert.Contains(t, buf.String(), "missing-a")
	assert.Contains(t, buf.String(), "missing-b")
}

func TestDetectScanTargetsNewFlowCliExcludedCwdWithNonExcludedInclude(t *testing.T) {
	baseDir, cleanUp := createTestDir(t)
	defer cleanUp()

	excludedCwd := filepath.Join(baseDir, "parent_only_excluded_for_agg")
	siblingNpm := filepath.Join(baseDir, "sibling_npm_for_agg_test")
	assert.NoError(t, os.MkdirAll(excludedCwd, 0o755))
	assert.NoError(t, os.MkdirAll(siblingNpm, 0o755))
	createEmptyFile(t, filepath.Join(siblingNpm, "package.json"))

	defer securityTestUtils.ChangeWDWithCallback(t, excludedCwd)()

	cmdRes := results.NewCommandResults(utils.SourceCode).SetEntitledForJas(true).SetSecretValidation(true)
	params := NewAuditParams()
	params.SetBomGenerator(xrayplugin.NewXrayLibBomGenerator())
	params.SetWorkingDirs([]string{siblingNpm})
	params.SetExclusions([]string{"*parent_only_excluded_for_agg*"})

	detectScanTargets(cmdRes, params)
	assert.Len(t, cmdRes.Targets, 1)
	tr := cmdRes.Targets[0]
	tr.DeprecatedAppsConfigModule = nil
	assert.Len(t, tr.Include, 1)
	assert.Equal(t, siblingNpm, tr.Include[0])
	hasNpm := false
	for _, tech := range tr.Technologies {
		if tech == techutils.Npm {
			hasNpm = true
		}
	}
	assert.True(t, hasNpm, "expected Npm among detected technologies")
}

func TestPopulateScanTargetsDetectedTechnologiesGuardCallbackIsNotSkippable(t *testing.T) {
	baseDir, cleanUp := createTestDir(t)
	defer cleanUp()

	mavenDir := filepath.Join(baseDir, "maven-wd")
	assert.NoError(t, os.MkdirAll(mavenDir, 0o755))
	createEmptyFile(t, filepath.Join(mavenDir, "pom.xml"))

	callbackErr := errors.New("environment guard failed")

	tests := []struct {
		name                string
		allowPartialResults bool
	}{
		{
			name:                "Partial results disabled - fail upon every error",
			allowPartialResults: false,
		},
		{
			name:                "allowPartialResults=true - callback error must still propagate",
			allowPartialResults: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmdRes := results.NewCommandResults(utils.SourceCode).SetEntitledForJas(true).SetSecretValidation(true).SetAllowPartialResults(tt.allowPartialResults)
			params := NewAuditParams()
			params.SetWorkingDirs([]string{mavenDir})
			params.SetIsRecursiveScan(false)
			params.SetBomGenerator(xrayplugin.NewXrayLibBomGenerator())
			params.SetDetectedTechnologiesGuardCallback(func(detected []techutils.Technology) error {
				return callbackErr
			})

			populateScanTargets(cmdRes, params)

			// The callback error must surface via GetErrors() regardless of AllowPartialResults
			assert.ErrorContains(t, cmdRes.GetErrors(), callbackErr.Error())
		})
	}
}

func TestShouldGenerateSbom(t *testing.T) {
	configProfileModulesWithSca := []services.Module{{
		ScanConfig: services.ScanConfig{
			ScaScannerConfig: services.ScaScannerConfig{
				EnableScaScan: true,
			},
		},
	}}
	configProfileModulesWithoutSca := []services.Module{{
		ScanConfig: services.ScanConfig{
			ScaScannerConfig: services.ScaScannerConfig{
				EnableScaScan: false,
			},
		},
	}}

	testCases := []struct {
		name        string
		params      *AuditParams
		scanResults *results.TargetResults
		expectSbom  bool
	}{
		{
			name: "include sbom requested explicitly",
			params: func() *AuditParams {
				params := NewAuditParams().SetResultsContext(results.ResultContext{IncludeSbom: true})
				params.SetScansToPerform([]utils.SubScanType{utils.SastScan})
				return params
			}(),
			expectSbom: true,
		},
		{
			name: "no specific scans requested",
			params: func() *AuditParams {
				params := NewAuditParams().SetResultsContext(results.ResultContext{})
				params.SetScansToPerform(nil)
				return params
			}(),
			expectSbom: true,
		},
		{
			name: "explicit sca scan requested",
			params: func() *AuditParams {
				params := NewAuditParams().SetResultsContext(results.ResultContext{})
				params.SetScansToPerform([]utils.SubScanType{utils.ScaScan})
				return params
			}(),
			expectSbom: true,
		},
		{
			name: "non sca scans with include sbom requested explicitly",
			params: func() *AuditParams {
				params := NewAuditParams().SetResultsContext(results.ResultContext{IncludeSbom: true})
				params.SetScansToPerform([]utils.SubScanType{utils.SastScan})
				return params
			}(),
			expectSbom: true,
		},
		{
			name: "non sca scans without config profile",
			params: func() *AuditParams {
				params := NewAuditParams().SetResultsContext(results.ResultContext{})
				params.SetScansToPerform([]utils.SubScanType{utils.SastScan})
				return params
			}(),
			expectSbom: false,
		},
		{
			name: "non sca scans with sca enabled in config profile",
			params: func() *AuditParams {
				params := NewAuditParams().SetResultsContext(results.ResultContext{})
				params.SetScansToPerform([]utils.SubScanType{utils.SastScan})
				return params
			}(),
			scanResults: &results.TargetResults{ScanTarget: results.ScanTarget{CentralConfigModules: configProfileModulesWithSca}},
			expectSbom:  true,
		},
		{
			name: "non sca scans with sca disabled in config profile",
			params: func() *AuditParams {
				params := NewAuditParams().SetResultsContext(results.ResultContext{})
				params.SetScansToPerform([]utils.SubScanType{utils.SastScan})
				return params
			}(),
			scanResults: &results.TargetResults{ScanTarget: results.ScanTarget{CentralConfigModules: configProfileModulesWithoutSca}},
			expectSbom:  false,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			assert.Equal(t, testCase.expectSbom, shouldGenerateSbom(testCase.scanResults, testCase.params))
		})
	}
}

// Note: Currently, if a config profile is provided, the scan will use the profile's settings, IGNORING jfrog-apps-config if exists.
func TestAuditWithConfigProfile(t *testing.T) {
	testDirPath := filepath.Join("..", "..", "tests", "testdata", "projects", "jas", "jas")
	testcases := []struct {
		name                    string
		configProfile           services.ConfigProfile
		expectedScaIssues       int
		expectedCaApplicable    int
		expectedCaUndetermined  int
		expectedCaNotCovered    int
		expectedCaNotApplicable int
		expectedSastIssues      int
		expectedServicesIssues  int
		expectedSecretsIssues   int
		expectedIacIssues       int
	}{
		{
			name: "Enable Sca scanner",
			configProfile: services.ConfigProfile{
				ProfileName: "Sca only",
				Modules: []services.Module{{
					ModuleId:     1,
					ModuleName:   "only-sca-module",
					PathFromRoot: ".",
					ScanConfig: services.ScanConfig{
						ScaScannerConfig: services.ScaScannerConfig{
							EnableScaScan: true,
						},
						ContextualAnalysisScannerConfig: services.CaScannerConfig{
							EnableCaScan: false,
						},
						SastScannerConfig: services.SastScannerConfig{
							EnableSastScan: false,
						},
						SecretsScannerConfig: services.SecretsScannerConfig{
							EnableSecretsScan: false,
						},
						IacScannerConfig: services.IacScannerConfig{
							EnableIacScan: false,
						},
						ServicesScannerConfig: services.ServicesScannerConfig{
							EnableServicesScan: false,
						},
					},
				}},
			},
			expectedScaIssues: 15,
		},
		{
			name: "Sca scanner enabled with exclusions",
			configProfile: services.ConfigProfile{
				ProfileName: "Sca-exclude-dirs",
				Modules: []services.Module{{
					ModuleId:     1,
					ModuleName:   "Sca-exclude-dirs-module",
					PathFromRoot: ".",
					ScanConfig: services.ScanConfig{
						ScaScannerConfig: services.ScaScannerConfig{
							EnableScaScan:   true,
							ExcludePatterns: []string{"*.*"},
						},
						ContextualAnalysisScannerConfig: services.CaScannerConfig{
							EnableCaScan: false,
						},
						SastScannerConfig: services.SastScannerConfig{
							EnableSastScan: false,
						},
						SecretsScannerConfig: services.SecretsScannerConfig{
							EnableSecretsScan: false,
						},
						IacScannerConfig: services.IacScannerConfig{
							EnableIacScan: false,
						},
						ServicesScannerConfig: services.ServicesScannerConfig{
							EnableServicesScan: false,
						},
					},
				}},
			},
			expectedScaIssues: 0,
		},
		{
			name: "Enable Sca and Applicability scanners",
			configProfile: services.ConfigProfile{
				ProfileName: "Sca&Applicability",
				Modules: []services.Module{{
					ModuleId:     1,
					ModuleName:   "sca-and-applicability",
					PathFromRoot: ".",
					ScanConfig: services.ScanConfig{
						ScaScannerConfig: services.ScaScannerConfig{
							EnableScaScan: true,
						},
						ContextualAnalysisScannerConfig: services.CaScannerConfig{
							EnableCaScan: true,
						},
						SastScannerConfig: services.SastScannerConfig{
							EnableSastScan: false,
						},
						SecretsScannerConfig: services.SecretsScannerConfig{
							EnableSecretsScan: false,
						},
						IacScannerConfig: services.IacScannerConfig{
							EnableIacScan: false,
						},
						ServicesScannerConfig: services.ServicesScannerConfig{
							EnableServicesScan: false,
						},
					},
				}},
			},
			expectedCaNotCovered: 15,
		},
		// TODO Add testcase for Sca and Applicability with exclusions after resolving the Glob patterns issues
		{
			name: "Enable only secrets scanner",
			configProfile: services.ConfigProfile{
				ProfileName: "only-secrets",
				Modules: []services.Module{{
					ModuleId:     1,
					ModuleName:   "only-secrets-module",
					PathFromRoot: ".",
					ScanConfig: services.ScanConfig{
						ScaScannerConfig: services.ScaScannerConfig{
							EnableScaScan: false,
						},
						ContextualAnalysisScannerConfig: services.CaScannerConfig{
							EnableCaScan: false,
						},
						SastScannerConfig: services.SastScannerConfig{
							EnableSastScan: false,
						},
						SecretsScannerConfig: services.SecretsScannerConfig{
							EnableSecretsScan: true,
						},
						IacScannerConfig: services.IacScannerConfig{
							EnableIacScan: false,
						},
						ServicesScannerConfig: services.ServicesScannerConfig{
							EnableServicesScan: false,
						},
					},
				}},
			},
			expectedSecretsIssues: 13,
		},
		{
			name: "Secrets scanner is enabled with exclusions",
			configProfile: services.ConfigProfile{
				ProfileName: "secrets-with-exclusions",
				Modules: []services.Module{{
					ModuleId:     1,
					ModuleName:   "secrets-with-exclusions-module",
					PathFromRoot: ".",
					ScanConfig: services.ScanConfig{
						ScaScannerConfig: services.ScaScannerConfig{
							EnableScaScan: false,
						},
						ContextualAnalysisScannerConfig: services.CaScannerConfig{
							EnableCaScan: false,
						},
						SastScannerConfig: services.SastScannerConfig{
							EnableSastScan: false,
						},
						SecretsScannerConfig: services.SecretsScannerConfig{
							EnableSecretsScan: true,
							ExcludePatterns:   []string{"**/*api_secrets*/**"},
						},
						IacScannerConfig: services.IacScannerConfig{
							EnableIacScan: false,
						},
						ServicesScannerConfig: services.ServicesScannerConfig{
							EnableServicesScan: false,
						},
					},
				}},
			},
			expectedSecretsIssues: 8,
		},
		{
			name: "Enable only Sast scanner",
			configProfile: services.ConfigProfile{
				ProfileName: "only-sast",
				Modules: []services.Module{{
					ModuleId:     1,
					ModuleName:   "only-sast-module",
					PathFromRoot: ".",
					ScanConfig: services.ScanConfig{
						ScaScannerConfig: services.ScaScannerConfig{
							EnableScaScan: false,
						},
						ContextualAnalysisScannerConfig: services.CaScannerConfig{
							EnableCaScan: false,
						},
						SastScannerConfig: services.SastScannerConfig{
							EnableSastScan: true,
						},
						SecretsScannerConfig: services.SecretsScannerConfig{
							EnableSecretsScan: false,
						},
						IacScannerConfig: services.IacScannerConfig{
							EnableIacScan: false,
						},
						ServicesScannerConfig: services.ServicesScannerConfig{
							EnableServicesScan: false,
						},
					},
				}},
			},
			expectedSastIssues: 2,
		},
		{
			name: "Sast scanner is enabled with exclusions",
			configProfile: services.ConfigProfile{
				ProfileName: "sast-with-exclusions",
				Modules: []services.Module{{
					ModuleId:     1,
					ModuleName:   "sast-with-exclusions-module",
					PathFromRoot: ".",
					ScanConfig: services.ScanConfig{
						ScaScannerConfig: services.ScaScannerConfig{
							EnableScaScan: false,
						},
						ContextualAnalysisScannerConfig: services.CaScannerConfig{
							EnableCaScan: false,
						},
						SastScannerConfig: services.SastScannerConfig{
							EnableSastScan:  true,
							ExcludePatterns: []string{"**/*flask_webgoat*/**"},
						},
						SecretsScannerConfig: services.SecretsScannerConfig{
							EnableSecretsScan: false,
						},
						IacScannerConfig: services.IacScannerConfig{
							EnableIacScan: false,
						},
						ServicesScannerConfig: services.ServicesScannerConfig{
							EnableServicesScan: false,
						},
					},
				}},
			},
			expectedSastIssues: 0,
		},
		{
			name: "Enable only IaC scanner",
			configProfile: services.ConfigProfile{
				ProfileName: "only-iac",
				Modules: []services.Module{{
					ModuleId:     1,
					ModuleName:   "only-iac-module",
					PathFromRoot: ".",
					ScanConfig: services.ScanConfig{
						ScaScannerConfig: services.ScaScannerConfig{
							EnableScaScan: false,
						},
						ContextualAnalysisScannerConfig: services.CaScannerConfig{
							EnableCaScan: false,
						},
						SastScannerConfig: services.SastScannerConfig{
							EnableSastScan: false,
						},
						SecretsScannerConfig: services.SecretsScannerConfig{
							EnableSecretsScan: false,
						},
						IacScannerConfig: services.IacScannerConfig{
							EnableIacScan: true,
						},
						ServicesScannerConfig: services.ServicesScannerConfig{
							EnableServicesScan: false,
						},
					},
				}},
			},
			expectedIacIssues: 9,
		},
		{
			name: "Iac is enabled with exclusions",
			configProfile: services.ConfigProfile{
				ProfileName: "iac-with-exclusions",
				Modules: []services.Module{{
					ModuleId:     1,
					ModuleName:   "iac-with-exclusions-module",
					PathFromRoot: ".",
					ScanConfig: services.ScanConfig{
						ScaScannerConfig: services.ScaScannerConfig{
							EnableScaScan: false,
						},
						ContextualAnalysisScannerConfig: services.CaScannerConfig{
							EnableCaScan: false,
						},
						SastScannerConfig: services.SastScannerConfig{
							EnableSastScan: false,
						},
						SecretsScannerConfig: services.SecretsScannerConfig{
							EnableSecretsScan: false,
						},
						IacScannerConfig: services.IacScannerConfig{
							EnableIacScan:   true,
							ExcludePatterns: []string{"**/*iac/gcp*/**"},
						},
						ServicesScannerConfig: services.ServicesScannerConfig{
							EnableServicesScan: false,
						},
					},
				}},
			},
			expectedIacIssues: 0,
		},
		{
			name: "Enable only Services scanner",
			configProfile: services.ConfigProfile{
				ProfileName: "only-services",
				Modules: []services.Module{{
					ModuleId:     1,
					ModuleName:   "only-services-module",
					PathFromRoot: ".",
					ScanConfig: services.ScanConfig{
						ScaScannerConfig: services.ScaScannerConfig{
							EnableScaScan: false,
						},
						ContextualAnalysisScannerConfig: services.CaScannerConfig{
							EnableCaScan: false,
						},
						SastScannerConfig: services.SastScannerConfig{
							EnableSastScan: false,
						},
						IacScannerConfig: services.IacScannerConfig{
							EnableIacScan: false,
						},
						ServicesScannerConfig: services.ServicesScannerConfig{
							EnableServicesScan: true,
						},
					},
				}},
			},
			expectedServicesIssues: 6,
		},
		{
			name: "Services scanner is enabled with exclusions",
			configProfile: services.ConfigProfile{
				ProfileName: "services-with-exclusions",
				Modules: []services.Module{{
					ModuleId:     1,
					ModuleName:   "services-with-exclusions-module",
					PathFromRoot: ".",
					ScanConfig: services.ScanConfig{
						ServicesScannerConfig: services.ServicesScannerConfig{
							EnableServicesScan: true,
							ExcludePatterns:    []string{"**/*.git*/**"},
						},
						ScaScannerConfig: services.ScaScannerConfig{
							EnableScaScan: false,
						},
						ContextualAnalysisScannerConfig: services.CaScannerConfig{
							EnableCaScan: false,
						},
						SastScannerConfig: services.SastScannerConfig{
							EnableSastScan: false,
						},
						SecretsScannerConfig: services.SecretsScannerConfig{
							EnableSecretsScan: false,
						},
						IacScannerConfig: services.IacScannerConfig{
							EnableIacScan: false,
						},
					},
				}},
			},
			expectedServicesIssues: 0,
		},
		{
			name: "Enable All Scanners",
			configProfile: services.ConfigProfile{
				ProfileName: "all-jas-scanners",
				Modules: []services.Module{{
					ModuleId:     1,
					ModuleName:   "all-jas-module",
					PathFromRoot: ".",
					ScanConfig: services.ScanConfig{
						ScaScannerConfig: services.ScaScannerConfig{
							EnableScaScan: true,
						},
						ContextualAnalysisScannerConfig: services.CaScannerConfig{
							EnableCaScan: true,
						},
						SastScannerConfig: services.SastScannerConfig{
							EnableSastScan: true,
						},
						SecretsScannerConfig: services.SecretsScannerConfig{
							EnableSecretsScan: true,
						},
						IacScannerConfig: services.IacScannerConfig{
							EnableIacScan: true,
						},
						ServicesScannerConfig: services.ServicesScannerConfig{
							EnableServicesScan: true,
						},
					},
				}},
			},
			expectedServicesIssues: 6,
			expectedSastIssues:     2,
			expectedSecretsIssues:  13,
			expectedIacIssues:      9,
			expectedScaIssues:      15,
			expectedCaNotCovered:   15,
		},
		{
			name: "All scanners enabled but some with exclude patterns",
			configProfile: services.ConfigProfile{
				ProfileName: "some-scanners-with-exclusions",
				Modules: []services.Module{{
					ModuleId:     1,
					ModuleName:   "some-scanners-with-exclusions-module",
					PathFromRoot: ".",
					ScanConfig: services.ScanConfig{
						ScaScannerConfig: services.ScaScannerConfig{
							EnableScaScan: true,
						},
						ContextualAnalysisScannerConfig: services.CaScannerConfig{
							EnableCaScan: true,
						},
						SastScannerConfig: services.SastScannerConfig{
							EnableSastScan:  true,
							ExcludePatterns: []string{"**/*flask_webgoat*/**"},
						},
						SecretsScannerConfig: services.SecretsScannerConfig{
							EnableSecretsScan: true,
							ExcludePatterns:   []string{"**/*api_secrets*/**"},
						},
						IacScannerConfig: services.IacScannerConfig{
							EnableIacScan: true,
						},
						ServicesScannerConfig: services.ServicesScannerConfig{
							EnableServicesScan: true,
						},
					},
				}},
			},
			expectedServicesIssues: 6,
			expectedSastIssues:     0,
			expectedSecretsIssues:  8,
			expectedIacIssues:      9,
			expectedScaIssues:      15,
			expectedCaNotCovered:   15,
		},
	}
	assert.NoError(t, securityTestUtils.PrepareAnalyzerManagerResource())
	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			mockServer, serverDetails, _ := validations.XrayServer(t, validations.MockServerParams{XrayVersion: services.ConfigProfileNewSchemaMinXrayVersion, XscVersion: services.ConfigProfileMinXscVersion})
			defer mockServer.Close()

			tempProjectPath, cleanUp := securityTestUtils.CreateTestProjectInTempDir(t, testDirPath)
			defer cleanUp()

			configProfile := testcase.configProfile
			auditBasicParams := (&AuditBasicParams{}).
				SetServerDetails(serverDetails).
				SetXrayVersion(utils.EntitlementsMinVersion).
				SetXscVersion(services.ConfigProfileMinXscVersion).
				SetOutputFormat(format.Table).
				SetUseJas(true).
				SetConfigProfile(&configProfile)

			auditParams := NewAuditParams().
				SetBomGenerator(xrayplugin.NewXrayLibBomGenerator()).
				SetScaScanStrategy(scangraph.NewScanGraphStrategy()).
				SetViolationGenerator(enforcer.NewPolicyEnforcerViolationGenerator()).
				SetRootDir(tempProjectPath).
				SetMultiScanId(validations.TestMsi).
				SetGraphBasicParams(auditBasicParams).
				SetResultsContext(results.ResultContext{IncludeVulnerabilities: true})

			auditResults := RunAudit(auditParams)
			assert.NoError(t, auditResults.GetErrors())

			summary, err := conversion.NewCommandResultsConvertor(conversion.ResultConvertParams{IncludeVulnerabilities: true}).ConvertToSummary(auditResults)
			assert.NoError(t, err)

			var scaResultsCount int
			// When checking Applicability results with ExactResultsMatch = true, the sum of all statuses should equal total Sca results amount. Else, we check the provided Sca issues amount
			if testcase.expectedCaApplicable > 0 || testcase.expectedCaNotApplicable > 0 || testcase.expectedCaNotCovered > 0 || testcase.expectedCaUndetermined > 0 {
				scaResultsCount = testcase.expectedCaApplicable + testcase.expectedCaNotApplicable + testcase.expectedCaNotCovered + testcase.expectedCaUndetermined
			} else {
				scaResultsCount = testcase.expectedScaIssues
			}
			validations.ValidateCommandSummaryOutput(t, validations.ValidationParams{
				Actual:            summary,
				ExactResultsMatch: true,
				Total:             &validations.TotalCount{Vulnerabilities: testcase.expectedSastIssues + testcase.expectedSecretsIssues + testcase.expectedIacIssues + scaResultsCount + testcase.expectedServicesIssues},
				Vulnerabilities: &validations.VulnerabilityCount{
					ValidateScan:                &validations.ScanCount{Sca: scaResultsCount, Sast: testcase.expectedSastIssues, Secrets: testcase.expectedSecretsIssues, Iac: testcase.expectedIacIssues, Services: testcase.expectedServicesIssues},
					ValidateApplicabilityStatus: &validations.ApplicabilityStatusCount{Applicable: testcase.expectedCaApplicable, NotApplicable: testcase.expectedCaNotApplicable, NotCovered: testcase.expectedCaNotCovered, Undetermined: testcase.expectedCaUndetermined},
				},
			})
		})
	}
}

// This test tests audit flow when providing --output-dir flag
func TestAuditWithScansOutputDir(t *testing.T) {
	assert.NoError(t, securityTestUtils.PrepareAnalyzerManagerResource())
	mockServer, serverDetails, _ := validations.XrayServer(t, validations.MockServerParams{XrayVersion: services.ConfigProfileNewSchemaMinXrayVersion})
	defer mockServer.Close()

	outputDirPath, removeOutputDirCallback := coreTests.CreateTempDirWithCallbackAndAssert(t)
	defer removeOutputDirCallback()

	tempProjectPath, cleanUp := securityTestUtils.CreateTestProjectInTempDir(t, filepath.Join("..", "..", "tests", "testdata", "projects", "jas", "jas"))
	defer cleanUp()

	auditBasicParams := (&AuditBasicParams{}).
		SetServerDetails(serverDetails).
		SetOutputFormat(format.Table).
		SetXrayVersion(services.ConfigProfileNewSchemaMinXrayVersion).
		SetUseJas(true).
		SetIsRecursiveScan(true)

	auditParams := NewAuditParams().
		SetRootDir(tempProjectPath).
		SetMultiScanId(validations.TestScaScanId).
		SetGraphBasicParams(auditBasicParams).
		SetResultsContext(results.ResultContext{IncludeVulnerabilities: true}).
		SetScansResultsOutputDir(outputDirPath).
		SetBomGenerator(xrayplugin.NewXrayLibBomGenerator()).
		SetScaScanStrategy(scangraph.NewScanGraphStrategy()).
		SetViolationGenerator(enforcer.NewPolicyEnforcerViolationGenerator())

	auditResults := RunAudit(auditParams)
	assert.NoError(t, auditResults.GetErrors())

	filesList, err := fileutils.ListFiles(outputDirPath, false)
	assert.NoError(t, err)
	assert.Len(t, filesList, 7)

	searchForStrWithSubString(t, filesList, "bom")
	searchForStrWithSubString(t, filesList, "sca")
	searchForStrWithSubString(t, filesList, "iac")
	searchForStrWithSubString(t, filesList, "sast")
	searchForStrWithSubString(t, filesList, "secrets")
	searchForStrWithSubString(t, filesList, "services")
	searchForStrWithSubString(t, filesList, "applicability")
}

func searchForStrWithSubString(t *testing.T, filesList []string, subString string) {
	for _, file := range filesList {
		if strings.Contains(file, subString) {
			return
		}
	}
	assert.Fail(t, fmt.Sprintf("File %s not found in the list", subString))
}

func TestAuditWithPartialResults(t *testing.T) {
	testcases := []struct {
		name                string
		allowPartialResults bool
		useJas              bool
		pipRequirementsFile string
		testDirPath         string
	}{
		{
			name:                "Failure in SCA during dependency tree construction",
			allowPartialResults: false,
			useJas:              false,
			testDirPath:         filepath.Join("..", "..", "tests", "testdata", "projects", "package-managers", "npm", "npm-un-installable"),
		},
		{
			name:                "Failure in SCA during scan itself",
			allowPartialResults: false,
			useJas:              false,
			testDirPath:         filepath.Join("..", "..", "tests", "testdata", "projects", "package-managers", "npm", "npm-project"),
		},
		{
			name:                "Failure in JAS scans",
			allowPartialResults: false,
			useJas:              true,
			pipRequirementsFile: "requirements.txt",
			testDirPath:         filepath.Join("..", "..", "tests", "testdata", "projects", "jas", "jas", "npm-project"),
		},
		{
			name:                "Skip failure in SCA during dependency tree construction",
			allowPartialResults: true,
			useJas:              false,
			testDirPath:         filepath.Join("..", "..", "tests", "testdata", "projects", "package-managers", "npm", "npm-un-installable"),
		},
		{
			name:                "Skip failure in SCA during scan itself",
			allowPartialResults: true,
			useJas:              false,
			testDirPath:         filepath.Join("..", "..", "tests", "testdata", "projects", "package-managers", "npm", "npm-project"),
		},
		{
			name:                "Skip failure in JAS scans",
			allowPartialResults: true,
			useJas:              true,
			pipRequirementsFile: "requirements.txt",
			testDirPath:         filepath.Join("..", "..", "tests", "testdata", "projects", "jas", "jas", "npm-project"),
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			serverMock, serverDetails := validations.CreateXrayRestsMockServer(func(w http.ResponseWriter, r *http.Request) {
				if r.RequestURI == "/xray/api/v1/system/version" {
					_, err := fmt.Fprintf(w, `{"version":"%s", "xray_revision": "xxx"}`, utils.EntitlementsMinVersion)
					if !assert.NoError(t, err) {
						return
					}
				}
				// All endpoints required to test failures in SCA scan
				if !testcase.useJas {
					if strings.Contains(r.RequestURI, "/xray/api/v1/scan/graph") && r.Method == http.MethodPost {
						// We set SCA scan graph API to fail
						w.WriteHeader(http.StatusBadRequest)
					}
				}

				// All endpoints required to test failures in JAS
				if testcase.useJas {
					if strings.Contains(r.RequestURI, "/xsc-gen-exe-analyzer-manager-local/v1") {
						w.WriteHeader(http.StatusBadRequest)
					}
					if strings.Contains(r.RequestURI, "api/v1/entitlements/feature/contextual_analysis") && r.Method == http.MethodGet {
						_, err := w.Write([]byte(`{"entitled":true,"feature_id":"contextual_analysis"}`))
						if !assert.NoError(t, err) {
							return
						}
					}
				}

			})
			defer serverMock.Close()

			tempProjectPath, cleanUp := securityTestUtils.CreateTestProjectInTempDir(t, testcase.testDirPath)
			defer cleanUp()

			if testcase.useJas {
				// In order to simulate failure in Jas process we fail the AM download by using the mock server for the download and failing the endpoint call there
				homeCallbackEnv := clientTests.SetEnvWithCallbackAndAssert(t, coreutils.HomeDir, filepath.Join(tempProjectPath, configTests.Out, "jfroghome"))
				err := commonCommands.NewConfigCommand(commonCommands.AddOrEdit, "testServer").SetDetails(serverDetails).SetInteractive(false).SetEncPassword(false).Run()
				assert.NoError(t, err)
				defer homeCallbackEnv()

				remoteCallbackEnv := clientTests.SetEnvWithCallbackAndAssert(t, coreutils.ReleasesRemoteEnv, "testServer/testRemoteRepo")
				defer remoteCallbackEnv()
			}

			auditBasicParams := (&AuditBasicParams{}).
				SetServerDetails(serverDetails).
				SetOutputFormat(format.Table).
				SetXrayVersion("3.108.0").
				SetUseJas(testcase.useJas).
				SetAllowPartialResults(testcase.allowPartialResults).
				SetPipRequirementsFile(testcase.pipRequirementsFile).
				SetIsRecursiveScan(true)

			auditParams := NewAuditParams().
				SetWorkingDirs([]string{tempProjectPath}).
				SetMultiScanId(validations.TestScaScanId).
				SetGraphBasicParams(auditBasicParams).
				SetResultsContext(results.ResultContext{IncludeVulnerabilities: true}).
				SetBomGenerator(buildinfo.NewBuildInfoBomGenerator()).
				SetScaScanStrategy(scangraph.NewScanGraphStrategy()).
				SetViolationGenerator(local.NewDeprecatedViolationGenerator())

			auditResults := RunAudit(auditParams)
			if testcase.allowPartialResults {
				assert.NoError(t, auditResults.GetErrors())
			} else {
				assert.Error(t, auditResults.GetErrors())
			}
		})
	}
}

func TestCreateResultsContext(t *testing.T) {
	mockWatches := []string{"watch-1", "watch-2"}
	mockProjectKey := "project"
	mockArtifactoryRepoPath := "repo/path"

	tests := []struct {
		name                    string
		xrayVersion             string
		expectedPlatformWatches xrayApi.ResourcesWatchesBody
	}{
		{
			name:                    "Git Repo Url Supported",
			xrayVersion:             xrayServices.MinXrayVersionGitRepoKey,
			expectedPlatformWatches: xrayApi.ResourcesWatchesBody{GitRepositoryWatches: mockWatches},
		},
		{
			name:        "Git Repo Url Not Supported (Backward Compatibility)",
			xrayVersion: "1.0.0",
		},
	}
	for _, test := range tests {
		testCaseExpectedGitRepoHttpsCloneUrl := ""
		expectedIncludeVulnerabilitiesIfOnlyGitRepoUrlProvided := false
		if len(test.expectedPlatformWatches.GitRepositoryWatches) > 0 {
			// We should include the value of gitRepoUrl only if a watch is assigned to this git_repository
			testCaseExpectedGitRepoHttpsCloneUrl = validations.TestMockGitInfo.Source.GitRepoHttpsCloneUrl
		} else {
			// If only the git repo url is provided but not supported or there are no defined watches, the expected includeVulnerabilities flag should be set to true even if not provided
			expectedIncludeVulnerabilitiesIfOnlyGitRepoUrlProvided = true
		}
		testCases := []struct {
			name string

			artifactoryRepoPath     string
			httpCloneUrl            string
			watches                 []string
			jfrogProjectKey         string
			includeVulnerabilities  bool
			includeLicenses         bool
			includeSbom             bool
			includeSnippetDetection bool

			expectedArtifactoryRepoPath     string
			expectedHttpCloneUrl            string
			expectedWatches                 []string
			expectedJfrogProjectKey         string
			expectedIncludeVulnerabilities  bool
			expectedIncludeLicenses         bool
			expectedIncludeSbom             bool
			expectedIncludeSnippetDetection bool
		}{
			{
				name:            "Only Vulnerabilities",
				includeLicenses: true,
				includeSbom:     true,
				// Since no violation context is provided, the includeVulnerabilities flag should be set to true even if not provided
				expectedIncludeVulnerabilities: true,
				expectedIncludeLicenses:        true,
				expectedIncludeSbom:            true,
			},
			{
				name:            "Watches",
				watches:         mockWatches,
				expectedWatches: mockWatches,
			},
			{
				name:                        "Artifactory Repo Path",
				artifactoryRepoPath:         mockArtifactoryRepoPath,
				expectedArtifactoryRepoPath: mockArtifactoryRepoPath,
			},
			{
				name:                    "Project key",
				jfrogProjectKey:         mockProjectKey,
				expectedJfrogProjectKey: mockProjectKey,
				includeLicenses:         true,
				expectedIncludeLicenses: true,
			},
			{
				name:                           "Git Clone Url",
				httpCloneUrl:                   validations.TestMockGitInfo.Source.GitRepoHttpsCloneUrl,
				expectedHttpCloneUrl:           testCaseExpectedGitRepoHttpsCloneUrl,
				expectedIncludeVulnerabilities: expectedIncludeVulnerabilitiesIfOnlyGitRepoUrlProvided,
			},
			{
				name:                            "Snippet Detection - no violation context",
				includeSnippetDetection:         true,
				expectedIncludeVulnerabilities:  true,
				expectedIncludeSnippetDetection: true,
			},
			{
				name:                    "All",
				httpCloneUrl:            validations.TestMockGitInfo.Source.GitRepoHttpsCloneUrl,
				watches:                 mockWatches,
				jfrogProjectKey:         mockProjectKey,
				includeVulnerabilities:  true,
				includeLicenses:         true,
				includeSbom:             true,
				includeSnippetDetection: true,

				expectedHttpCloneUrl:            testCaseExpectedGitRepoHttpsCloneUrl,
				expectedWatches:                 mockWatches,
				expectedJfrogProjectKey:         mockProjectKey,
				expectedIncludeVulnerabilities:  true,
				expectedIncludeLicenses:         true,
				expectedIncludeSbom:             true,
				expectedIncludeSnippetDetection: true,
			},
		}
		for _, testCase := range testCases {
			t.Run(fmt.Sprintf("%s - %s", test.name, testCase.name), func(t *testing.T) {
				mockServer, serverDetails, _ := validations.XrayServer(t, validations.MockServerParams{XrayVersion: test.xrayVersion, ReturnMockPlatformWatches: test.expectedPlatformWatches})
				defer mockServer.Close()
				context := CreateAuditResultsContext(serverDetails, test.xrayVersion, testCase.watches, testCase.artifactoryRepoPath, testCase.jfrogProjectKey, testCase.httpCloneUrl, testCase.includeVulnerabilities, testCase.includeLicenses, testCase.includeSbom, testCase.includeSnippetDetection)
				assert.Equal(t, testCase.expectedArtifactoryRepoPath, context.RepoPath)
				assert.Equal(t, testCase.expectedHttpCloneUrl, context.GitRepoHttpsCloneUrl)
				assert.Equal(t, testCase.expectedWatches, context.Watches)
				assert.Equal(t, testCase.expectedJfrogProjectKey, context.ProjectKey)
				assert.Equal(t, testCase.expectedIncludeVulnerabilities, context.IncludeVulnerabilities)
				assert.Equal(t, testCase.expectedIncludeLicenses, context.IncludeLicenses)
				assert.Equal(t, testCase.expectedIncludeSbom, context.IncludeSbom)
				assert.Equal(t, testCase.expectedIncludeSnippetDetection, context.IncludeSnippetDetection)
			})
		}
	}
}

func TestAudit_DiffScanFlow(t *testing.T) {
	assert.NoError(t, securityTestUtils.PrepareAnalyzerManagerResource())
	tempProjectPath, cleanUp := securityTestUtils.CreateTestProjectInTempDir(t, filepath.Join("..", "..", "tests", "testdata", "projects", "jas", "jas"))
	defer cleanUp()

	testCases := []struct {
		name                  string
		resultsToCompare      *results.SecurityCommandResults
		expectedApiCallsCount map[string]int
	}{
		{
			name:                  "No results to compare, no api scan calls",
			expectedApiCallsCount: map[string]int{},
		},
		{
			name: "with results to compare, api scan calls",
			resultsToCompare: &results.SecurityCommandResults{
				Targets: []*results.TargetResults{
					{
						ScanTarget: results.ScanTarget{
							Target:       tempProjectPath,
							Technologies: []techutils.Technology{techutils.Pip},
						},
						ScaResults: &results.ScaScanResults{
							Sbom: &cyclonedx.BOM{
								Components: &[]cyclonedx.Component{
									{
										PackageURL: "pkg:pypi/werkzeug@1.0.2",
										BOMRef:     "pypi:werkzeug@1.0.2",
										Name:       "werkzeug",
										Version:    "1.0.2",
										Type:       "Python",
									},
									{
										PackageURL: "pkg:pypi/pyyaml@5.2",
										BOMRef:     "pypi:pyyaml@5.2",
										Name:       "pyyaml",
										Version:    "5.2",
										Type:       "Python",
									},
									{
										PackageURL: "pkg:pypi/wasabi@1.1.3",
										BOMRef:     "pypi:wasabi@1.1.3",
										Name:       "wasabi",
										Version:    "1.1.3",
										Type:       "Python",
									},
								},
							},
						},
					},
				},
			},
			expectedApiCallsCount: map[string]int{
				validations.GraphScanPostAPI: 1,
				validations.GraphScanGetAPI:  1,
			},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			testParams := validations.MockServerParams{
				XrayVersion: utils.EntitlementsMinVersion,
				XscVersion:  services.ConfigProfileMinXscVersion,
			}
			mockServer, serverDetails, apiCallsCount := validations.XrayServer(t, testParams)
			defer mockServer.Close()

			auditBasicParams := (&AuditBasicParams{}).
				SetServerDetails(serverDetails).
				SetXrayVersion(utils.EntitlementsMinVersion).
				SetXscVersion(services.ConfigProfileMinXscVersion).
				SetOutputFormat(format.SimpleJson).
				SetUseJas(false)

			auditParams := NewAuditParams().
				SetWorkingDirs([]string{tempProjectPath}).
				SetMultiScanId(validations.TestMsi).
				SetGraphBasicParams(auditBasicParams).
				SetResultsContext(results.ResultContext{IncludeVulnerabilities: true}).
				SetDiffMode(true).
				SetResultsToCompare(tc.resultsToCompare).
				SetBomGenerator(buildinfo.NewBuildInfoBomGenerator()).
				SetScaScanStrategy(scangraph.NewScanGraphStrategy()).
				SetViolationGenerator(local.NewDeprecatedViolationGenerator())

			auditResults := RunAudit(auditParams)
			assert.NoError(t, auditResults.GetErrors())
			assert.Equal(t, tc.expectedApiCallsCount, *apiCallsCount)
		})
	}
}

func createTestDir(t *testing.T) (directory string, cleanUp func()) {
	tmpDir, err := fileutils.CreateTempDir()
	assert.NoError(t, err)

	// Temp dir structure:
	// tempDir
	// ├── dir
	// │   ├── maven
	// │   │   ├── maven-sub
	// │   │   └── maven-sub
	// │   ├── npm
	// │   └── go
	// ├── yarn
	// │   ├── Pip
	// │   └── Pipenv
	// └── Nuget
	//	   ├── Nuget-sub

	dir := createEmptyDir(t, filepath.Join(tmpDir, "dir"))
	// Maven
	maven := createEmptyDir(t, filepath.Join(dir, "maven"))
	createEmptyFile(t, filepath.Join(maven, "pom.xml"))
	mavenSub := createEmptyDir(t, filepath.Join(maven, "maven-sub"))
	createEmptyFile(t, filepath.Join(mavenSub, "pom.xml"))
	mavenSub2 := createEmptyDir(t, filepath.Join(maven, "maven-sub2"))
	createEmptyFile(t, filepath.Join(mavenSub2, "pom.xml"))
	// Npm
	npm := createEmptyDir(t, filepath.Join(dir, "npm"))
	createEmptyFile(t, filepath.Join(npm, "package.json"))
	createEmptyFile(t, filepath.Join(npm, "package-lock.json"))
	// Go
	goDir := createEmptyDir(t, filepath.Join(dir, "go"))
	createEmptyFile(t, filepath.Join(goDir, "go.mod"))
	// Yarn
	yarn := createEmptyDir(t, filepath.Join(tmpDir, "yarn"))
	createEmptyFile(t, filepath.Join(yarn, "package.json"))
	createEmptyFile(t, filepath.Join(yarn, "yarn.lock"))
	// Pip
	pip := createEmptyDir(t, filepath.Join(yarn, "Pip"))
	createEmptyFile(t, filepath.Join(pip, "requirements.txt"))
	// Pipenv
	pipenv := createEmptyDir(t, filepath.Join(yarn, "Pipenv"))
	createEmptyFile(t, filepath.Join(pipenv, "Pipfile"))
	createEmptyFile(t, filepath.Join(pipenv, "Pipfile.lock"))
	// Nuget
	nuget := createEmptyDir(t, filepath.Join(tmpDir, "Nuget"))
	createEmptyFile(t, filepath.Join(nuget, "project.sln"))
	nugetSub := createEmptyDir(t, filepath.Join(nuget, "Nuget-sub"))
	createEmptyFile(t, filepath.Join(nugetSub, "project.csproj"))

	return tmpDir, func() {
		assert.NoError(t, fileutils.RemoveTempDir(tmpDir), "Couldn't removeAll: "+tmpDir)
	}
}

func createEmptyDir(t *testing.T, path string) string {
	assert.NoError(t, fileutils.CreateDirIfNotExist(path))
	return path
}

func createEmptyFile(t *testing.T, path string) {
	file, err := os.Create(path)
	assert.NoError(t, err)
	assert.NoError(t, file.Close())
}

func TestFilterAmbiguousPipUvTargets(t *testing.T) {
	tests := []struct {
		name      string
		setup     func(t *testing.T) map[techutils.Technology]map[string][]string
		expectPip bool
		expectUv  bool
		check     func(t *testing.T, got map[techutils.Technology]map[string][]string)
	}{
		{
			name: "overlap uv.lock in shared dir drops pip",
			setup: func(t *testing.T) map[techutils.Technology]map[string][]string {
				dir := t.TempDir()
				require.NoError(t, os.WriteFile(filepath.Join(dir, "pyproject.toml"), []byte("[project]\nname = \"demo\"\n"), 0o644))
				require.NoError(t, os.WriteFile(filepath.Join(dir, "uv.lock"), []byte("version = 1\n"), 0o644))
				return map[techutils.Technology]map[string][]string{
					techutils.Pip: {dir: {filepath.Join(dir, "pyproject.toml")}},
					techutils.Uv:  {dir: {filepath.Join(dir, "uv.lock")}},
				}
			},
			expectUv: true,
		},
		{
			name: "overlap pip-exclusive file in shared dir drops uv",
			setup: func(t *testing.T) map[techutils.Technology]map[string][]string {
				dir := t.TempDir()
				require.NoError(t, os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("requests==2.31.0\n"), 0o644))
				require.NoError(t, os.WriteFile(filepath.Join(dir, "uv.lock"), []byte("# stray\n"), 0o644))
				return map[techutils.Technology]map[string][]string{
					techutils.Pip: {dir: {filepath.Join(dir, "requirements.txt")}},
					techutils.Uv:  {dir: {filepath.Join(dir, "uv.lock")}},
				}
			},
			expectPip: true,
		},
		{
			name: "pip-only is unchanged",
			setup: func(t *testing.T) map[techutils.Technology]map[string][]string {
				dir := t.TempDir()
				return map[techutils.Technology]map[string][]string{
					techutils.Pip: {dir: {filepath.Join(dir, "pyproject.toml")}},
				}
			},
			expectPip: true,
		},
		{
			name: "pip-only pyproject.toml [tool.uv] without uv.lock promotes to uv",
			setup: func(t *testing.T) map[techutils.Technology]map[string][]string {
				dir := t.TempDir()
				require.NoError(t, os.WriteFile(filepath.Join(dir, "pyproject.toml"), []byte("[tool.uv]\npython = \"3.12\"\n"), 0o644))
				return map[techutils.Technology]map[string][]string{
					techutils.Pip: {dir: {filepath.Join(dir, "pyproject.toml")}},
				}
			},
			expectUv: true,
		},
		{
			name: "uv-only is unchanged",
			setup: func(t *testing.T) map[techutils.Technology]map[string][]string {
				dir := t.TempDir()
				return map[techutils.Technology]map[string][]string{
					techutils.Uv: {dir: {filepath.Join(dir, "uv.lock")}},
				}
			},
			expectUv: true,
		},
		{
			name: "in-place delete keeps non-overlapping pip working dir",
			setup: func(t *testing.T) map[techutils.Technology]map[string][]string {
				pipOnly := t.TempDir()
				shared := t.TempDir()
				require.NoError(t, os.WriteFile(filepath.Join(pipOnly, "requirements.txt"), []byte("requests==2.31.0\n"), 0o644))
				require.NoError(t, os.WriteFile(filepath.Join(shared, "pyproject.toml"), []byte("[project]\nname = \"demo\"\n"), 0o644))
				require.NoError(t, os.WriteFile(filepath.Join(shared, "uv.lock"), []byte("version = 1\n"), 0o644))
				return map[techutils.Technology]map[string][]string{
					techutils.Pip: {
						pipOnly: {filepath.Join(pipOnly, "requirements.txt")},
						shared:  {filepath.Join(shared, "pyproject.toml")},
					},
					techutils.Uv: {shared: {filepath.Join(shared, "uv.lock")}},
				}
			},
			expectPip: true,
			expectUv:  true,
			check: func(t *testing.T, got map[techutils.Technology]map[string][]string) {
				assert.Len(t, got[techutils.Pip], 1)
				assert.Len(t, got[techutils.Uv], 1)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := filterAmbiguousPipUvTargets(tc.setup(t))
			_, hasPip := got[techutils.Pip]
			_, hasUv := got[techutils.Uv]
			assert.Equal(t, tc.expectPip, hasPip)
			assert.Equal(t, tc.expectUv, hasUv)
			if hasPip {
				assert.NotEmpty(t, got[techutils.Pip])
			}
			if hasUv {
				assert.NotEmpty(t, got[techutils.Uv])
			}
			if tc.check != nil {
				tc.check(t, got)
			}
		})
	}
}

func TestDetectTechnologiesInTargetNestedUv(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "pkg", "python")
	require.NoError(t, os.MkdirAll(nested, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(nested, "pyproject.toml"), []byte("[project]\nname = \"demo\"\nversion = \"0.1.0\"\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(nested, "uv.lock"), []byte("version = 1\n"), 0o644))

	techs := detectTechnologiesInTarget(results.ScanTarget{Target: root}, NewAuditParams())
	assert.Contains(t, techs, techutils.Uv)
	assert.NotContains(t, techs, techutils.Pip)
}

func TestIsEntitledForTransitiveContextualAnalysis(t *testing.T) {
	newXrayManagerAndParams := func(t *testing.T, handler http.HandlerFunc) *xray.XrayServicesManager {
		server := httptest.NewServer(handler)
		t.Cleanup(server.Close)
		xrayManager, err := corexray.CreateXrayServiceManager(&config.ServerDetails{XrayUrl: server.URL + "/"})
		require.NoError(t, err)
		return xrayManager
	}
	newParams := func() *AuditParams {
		params := NewAuditParams()
		params.SetXrayVersion("3.70.0")
		return params
	}

	t.Run("no JAS entitlement - false without calling Xray", func(t *testing.T) {
		called := false
		xrayManager := newXrayManagerAndParams(t, func(w http.ResponseWriter, r *http.Request) {
			called = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"entitled":true}`))
		})
		assert.False(t, isEntitledForTransitiveContextualAnalysis(false, xrayManager, newParams()))
		assert.False(t, called)
	})

	t.Run("transitive entitlement disabled - false", func(t *testing.T) {
		xrayManager := newXrayManagerAndParams(t, func(w http.ResponseWriter, r *http.Request) {
			assert.Contains(t, r.URL.Path, "transitive_contextual_analysis")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"entitled":false}`))
		})
		assert.False(t, isEntitledForTransitiveContextualAnalysis(true, xrayManager, newParams()))
	})

	t.Run("entitlement API error - false, no error propagated", func(t *testing.T) {
		xrayManager := newXrayManagerAndParams(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		})
		assert.False(t, isEntitledForTransitiveContextualAnalysis(true, xrayManager, newParams()))
	})

	t.Run("JAS entitled and transitive entitlement enabled - true", func(t *testing.T) {
		xrayManager := newXrayManagerAndParams(t, func(w http.ResponseWriter, r *http.Request) {
			assert.Contains(t, r.URL.Path, "transitive_contextual_analysis")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"entitled":true}`))
		})
		assert.True(t, isEntitledForTransitiveContextualAnalysis(true, xrayManager, newParams()))
	})
}

// initAuditCmdResults must never surface the transitive_contextual_analysis entitlement check as a general error,
// and the gate must not leak into the output Entitlements metadata (it's an internal control bool on AuditParams).
func TestInitAuditCmdResults_TransitiveContextualAnalysis_ErrorDoesNotFailAuditOrLeakToOutput(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "entitlements/feature/transitive_contextual_analysis") {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		// Regular JAS entitlement (and anything else queried along the way) is entitled.
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"entitled":true}`))
	}))
	defer server.Close()

	params := NewAuditParams()
	params.SetServerDetails(&config.ServerDetails{XrayUrl: server.URL + "/"})
	params.SetXrayVersion("3.70.0")
	params.SetUseJas(true)
	// Restrict to a non-JAS scan so IsJASRequested is false and the test doesn't depend on locally installed software.
	params.SetScansToPerform([]utils.SubScanType{utils.ScaScan})

	cmdResults := initAuditCmdResults(params)
	require.Empty(t, cmdResults.GetErrors())
	assert.True(t, cmdResults.Entitlements.Jas, "sanity check: regular JAS entitlement must remain unaffected")
	assert.False(t, cmdResults.IsTransitiveContextualAnalysisEnabled())

	entitlementsJson, err := utils.GetAsJsonBytes(cmdResults.Entitlements, false, false)
	require.NoError(t, err)
	assert.NotContains(t, string(entitlementsJson), "transitive_contextual_analysis")
}

func TestProcessScanResultsSetsUploadedArtifactPath(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "scan-cdx/upload") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(services.UploadScanCdxResponse{Repository: "frogbot", Path: "git.example.com:8443/collection/repo/main/commits/source_code.cdx.json"})
	}))
	defer server.Close()
	auditBasicParams := (&AuditBasicParams{}).
		SetServerDetails(&config.ServerDetails{XrayUrl: server.URL + "/"}).
		SetXrayVersion(utils.XrayCdxUploadMinVersion)
	params := NewAuditParams().
		SetGraphBasicParams(auditBasicParams).
		SetUploadCdxResults(true).
		SetRtResultRepository("frogbot")

	cmdResults := processScanResults(params, results.NewCommandResults(utils.SourceCode))

	require.NoError(t, cmdResults.GetErrors())
	assert.Equal(t, "frogbot/git.example.com:8443/collection/repo/main/commits/source_code.cdx.json", cmdResults.UploadedArtifactPath)
}

func newUiRouteAuditParams(serverDetails *config.ServerDetails) *AuditParams {
	return NewAuditParams().
		SetGraphBasicParams((&AuditBasicParams{}).SetServerDetails(serverDetails).SetXrayVersion(utils.XrayCdxUploadMinVersion)).
		SetUploadCdxResults(true).
		SetRtResultRepository("frogbot").
		SetGitContext(&validations.TestMockGitInfo)
}

func newUiRouteMockParams() validations.MockServerParams {
	return validations.MockServerParams{
		XrayVersion:           utils.XrayCdxUploadMinVersion,
		CdxUploadRepo:         "frogbot",
		CdxUploadPath:         "git.example.com/org/repo/main/commits/source_code.cdx.json",
		ArtifactStatuses:      []string{"SCANNING"},
		ScanResultsUiRouteUrl: validations.TestPlatformUrl + "ui/scans-list/git-repos-scans/repo",
	}
}

func setUiRoutePolling(t *testing.T, interval, timeout time.Duration) {
	prevInterval, prevTimeout := xsc.UiRoutePollingInterval, xsc.UiRoutePollingTimeout
	t.Cleanup(func() { xsc.UiRoutePollingInterval, xsc.UiRoutePollingTimeout = prevInterval, prevTimeout })
	xsc.UiRoutePollingInterval, xsc.UiRoutePollingTimeout = interval, timeout
}

// Xray creates the record of the upload while the scan is running, the scan may be SCANNING before that:
// the route answers 404 "record not found" or (re-scan of the same commit) the record of the previous upload.
func TestProcessScanResultsSetsResultsPlatformUrlWhenRecordIsNotPersistedYet(t *testing.T) {
	testCases := []struct {
		name           string
		notFoundCalls  int
		previousCalls  int
		expectedRoutes int
	}{
		{name: "record exists immediately", expectedRoutes: 1},
		{name: "record not found", notFoundCalls: 2, expectedRoutes: 3},
		{name: "previous upload record", previousCalls: 2, expectedRoutes: 3},
		{name: "record not found and then previous upload record", notFoundCalls: 1, previousCalls: 1, expectedRoutes: 3},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			setUiRoutePolling(t, 10*time.Millisecond, 5*time.Second)
			params := newUiRouteMockParams()
			params.ScanResultsUiRouteNotFoundCalls, params.ScanResultsUiRoutePreviousUploadCalls = tc.notFoundCalls, tc.previousCalls
			mockServer, serverDetails, apiCallCounts := validations.XrayServer(t, params)
			defer mockServer.Close()

			cmdResults := processScanResults(newUiRouteAuditParams(serverDetails), results.NewCommandResults(utils.SourceCode))

			require.NoError(t, cmdResults.GetErrors())
			assert.Equal(t, params.ScanResultsUiRouteUrl, cmdResults.ResultsPlatformUrl)
			assert.Equal(t, tc.expectedRoutes, (*apiCallCounts)[validations.ScanResultsUiRouteAPI])
		})
	}
}

// The record is never persisted: stop retrying after the timeout, the results are not affected (only the URL is missing).
func TestProcessScanResultsSkipsResultsPlatformUrlWhenRecordIsNeverPersisted(t *testing.T) {
	setUiRoutePolling(t, 10*time.Millisecond, 100*time.Millisecond)
	params := newUiRouteMockParams()
	params.ScanResultsUiRouteNotFoundCalls = 1 << 20
	mockServer, serverDetails, apiCallCounts := validations.XrayServer(t, params)
	defer mockServer.Close()

	cmdResults := processScanResults(newUiRouteAuditParams(serverDetails), results.NewCommandResults(utils.SourceCode))

	require.NoError(t, cmdResults.GetErrors())
	assert.Empty(t, cmdResults.ResultsPlatformUrl)
	assert.Greater(t, (*apiCallCounts)[validations.ScanResultsUiRouteAPI], 1)
}
