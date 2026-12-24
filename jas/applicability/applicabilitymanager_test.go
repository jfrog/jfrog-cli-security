package applicability

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CycloneDX/cyclonedx-go"
	jfrogappsconfig "github.com/jfrog/jfrog-apps-config/go"
	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-core/v2/utils/coreutils"
	"github.com/jfrog/jfrog-cli-security/jas"
	catalogutils "github.com/jfrog/jfrog-cli-security/utils/catalog"
	"github.com/jfrog/jfrog-cli-security/utils/jasutils"
	"github.com/jfrog/jfrog-cli-security/utils/results"
	"github.com/jfrog/jfrog-cli-security/utils/techutils"
	catalogServices "github.com/jfrog/jfrog-client-go/catalog/services"
	"github.com/jfrog/jfrog-client-go/xray/services"
	xrayutils "github.com/jfrog/jfrog-client-go/xray/services/utils"
	"github.com/stretchr/testify/assert"
	"gopkg.in/yaml.v3"
)

var mockDirectDependencies = []string{"issueId_2_direct_dependency", "issueId_1_direct_dependency"}
var mockMultiRootDirectDependencies = []string{"issueId_2_direct_dependency", "issueId_1_direct_dependency", "issueId_3_direct_dependency", "issueId_4_direct_dependency"}

func TestNewApplicabilityScanManager_InputIsValid(t *testing.T) {
	scanner, cleanUp := jas.InitJasTest(t)
	defer cleanUp()
	// Act
	directComponentsCves, inDirectComponentsCves := results.ExtractCvesFromScanResponse(jas.FakeBasicXrayResults, mockDirectDependencies)
	applicabilityManager := newApplicabilityScanManager(directComponentsCves, inDirectComponentsCves, nil, scanner, false, ApplicabilityScannerType, "temoDirPath")

	// Assert
	if assert.NotNil(t, applicabilityManager) {
		assert.NotEmpty(t, applicabilityManager.configFileName)
		assert.NotEmpty(t, applicabilityManager.resultsFileName)
		assert.Len(t, applicabilityManager.directDependenciesCves, 5)
	}
}

func TestNewApplicabilityScanManager_DependencyTreeDoesntExist(t *testing.T) {
	scanner, cleanUp := jas.InitJasTest(t)
	defer cleanUp()
	// Act
	directComponentsCves, inDirectComponentsCves := results.ExtractCvesFromScanResponse(jas.FakeBasicXrayResults, nil)
	applicabilityManager := newApplicabilityScanManager(directComponentsCves, inDirectComponentsCves, nil, scanner, false, ApplicabilityScannerType, "tempDirPath")

	// Assert
	if assert.NotNil(t, applicabilityManager) {
		assert.NotNil(t, applicabilityManager.scanner.ScannerDirCleanupFunc)
		assert.NotEmpty(t, applicabilityManager.configFileName)
		assert.NotEmpty(t, applicabilityManager.resultsFileName)
		assert.Empty(t, applicabilityManager.directDependenciesCves)
	}
}

func TestNewApplicabilityScanManager_NoDirectDependenciesInScan(t *testing.T) {
	// Arrange
	var noDirectDependenciesResults = []services.ScanResponse{
		{
			ScanId: "scanId_1",
			Vulnerabilities: []services.Vulnerability{
				{IssueId: "issueId_1", Technology: techutils.Pipenv.String(),
					Cves: []services.Cve{{Id: "testCve1"}, {Id: "testCve2"}, {Id: "testCve3"}},
					Components: map[string]services.Component{
						"issueId_1_non_direct_dependency": {}}},
			},
			Violations: []services.Violation{
				{IssueId: "issueId_2", Technology: techutils.Pipenv.String(),
					Cves: []services.Cve{{Id: "testCve4"}, {Id: "testCve5"}},
					Components: map[string]services.Component{
						"issueId_2_non_direct_dependency": {}}},
			},
		},
	}
	jas.FakeBasicXrayResults[0].Vulnerabilities[0].Components["issueId_1_non_direct_dependency"] = services.Component{}
	jas.FakeBasicXrayResults[0].Violations[0].Components["issueId_2_non_direct_dependency"] = services.Component{}

	// Act
	scanner, cleanUp := jas.InitJasTest(t)
	defer cleanUp()
	directComponentsCves, inDirectComponentsCves := results.ExtractCvesFromScanResponse(noDirectDependenciesResults, mockDirectDependencies)
	applicabilityManager := newApplicabilityScanManager(directComponentsCves, inDirectComponentsCves, nil, scanner, false, ApplicabilityScannerType, "temoDirPath")
	assertApplicabilityScanner(t, applicabilityManager)
	// ThirdPartyContextual shouldn't change anything here as this is not npm.
	applicabilityManager = newApplicabilityScanManager(directComponentsCves, inDirectComponentsCves, nil, scanner, true, ApplicabilityScannerType, "temoDirPath")
	assertApplicabilityScanner(t, applicabilityManager)
}

func assertApplicabilityScanner(t *testing.T, applicabilityManager *ApplicabilityScanManager) {
	if assert.NotNil(t, applicabilityManager) {
		assert.NotEmpty(t, applicabilityManager.configFileName)
		assert.NotEmpty(t, applicabilityManager.resultsFileName)
		// Non-direct dependencies should not be added
		assert.Empty(t, applicabilityManager.directDependenciesCves)
	}
}

func TestNewApplicabilityScanManager_MultipleDependencyTrees(t *testing.T) {
	// Arrange
	scanner, cleanUp := jas.InitJasTest(t)
	defer cleanUp()
	// Act
	directComponentsCves, inDirectComponentsCves := results.ExtractCvesFromScanResponse(jas.FakeBasicXrayResults, mockMultiRootDirectDependencies)
	applicabilityManager := newApplicabilityScanManager(directComponentsCves, inDirectComponentsCves, nil, scanner, false, ApplicabilityScannerType, "temoDirPath")

	// Assert
	if assert.NotNil(t, applicabilityManager) {
		assert.NotEmpty(t, applicabilityManager.configFileName)
		assert.NotEmpty(t, applicabilityManager.resultsFileName)
		assert.Len(t, applicabilityManager.directDependenciesCves, 5)
	}
}

func TestNewApplicabilityScanManager_ViolationsDontExistInResults(t *testing.T) {
	// Arrange
	noViolationScanResponse := []services.ScanResponse{
		{
			ScanId: "scanId_1",
			Vulnerabilities: []services.Vulnerability{
				{IssueId: "issueId_1", Technology: techutils.Pipenv.String(),
					Cves:       []services.Cve{{Id: "test_cve_1"}, {Id: "test_cve_2"}, {Id: "test_cve_3"}},
					Components: map[string]services.Component{"issueId_1_direct_dependency": {}}},
			},
		},
	}
	scanner, cleanUp := jas.InitJasTest(t)
	defer cleanUp()

	// Act
	directComponentsCves, inDirectComponentsCves := results.ExtractCvesFromScanResponse(noViolationScanResponse, mockDirectDependencies)
	applicabilityManager := newApplicabilityScanManager(directComponentsCves, inDirectComponentsCves, nil, scanner, false, ApplicabilityScannerType, "temoDirPath")

	// Assert
	if assert.NotNil(t, applicabilityManager) {
		assert.NotEmpty(t, applicabilityManager.configFileName)
		assert.NotEmpty(t, applicabilityManager.resultsFileName)
		assert.Len(t, applicabilityManager.directDependenciesCves, 3)
	}
}

func TestNewApplicabilityScanManager_VulnerabilitiesDontExist(t *testing.T) {
	// Arrange
	noVulnerabilitiesScanResponse := []services.ScanResponse{
		{
			ScanId: "scanId_1",
			Violations: []services.Violation{
				{IssueId: "issueId_2", Technology: techutils.Pipenv.String(),
					Cves:       []services.Cve{{Id: "test_cve_3"}, {Id: "test_cve_4"}},
					Components: map[string]services.Component{"issueId_2_direct_dependency": {}}},
			},
		},
	}
	scanner, cleanUp := jas.InitJasTest(t)
	defer cleanUp()

	// Act
	directComponentsCves, inDirectComponentsCves := results.ExtractCvesFromScanResponse(noVulnerabilitiesScanResponse, mockDirectDependencies)
	applicabilityManager := newApplicabilityScanManager(directComponentsCves, inDirectComponentsCves, nil, scanner, false, ApplicabilityScannerType, "temoDirPath")

	// Assert
	if assert.NotNil(t, applicabilityManager) {
		assert.NotEmpty(t, applicabilityManager.configFileName)
		assert.NotEmpty(t, applicabilityManager.resultsFileName)
		assert.Len(t, applicabilityManager.directDependenciesCves, 2)
	}
}

func TestApplicabilityScan_CreateDeprecatedConfigFile_VerifyFileWasCreated(t *testing.T) {
	// Arrange
	scanner, cleanUp := jas.InitJasTest(t)
	defer cleanUp()

	scannerTempDir, err := jas.CreateScannerTempDirectory(scanner, string(jasutils.Applicability), 0)
	require.NoError(t, err)
	directCves, indirectCves := results.ExtractCvesFromScanResponse(jas.FakeBasicXrayResults, []string{"issueId_1_direct_dependency", "issueId_2_direct_dependency"})
	applicabilityManager := newApplicabilityScanManager(directCves, indirectCves, nil, scanner, false, ApplicabilityScannerType, scannerTempDir)

	currWd, err := coreutils.GetWorkingDirectory()
	assert.NoError(t, err)
	err = applicabilityManager.deprecatedCreateConfigFile(jfrogappsconfig.Module{SourceRoot: currWd}, []string{})
	assert.NoError(t, err)

	defer func() {
		err = os.Remove(applicabilityManager.configFileName)
		assert.NoError(t, err)
	}()

	_, fileNotExistError := os.Stat(applicabilityManager.configFileName)
	assert.NoError(t, fileNotExistError)
	fileContent, err := os.ReadFile(applicabilityManager.configFileName)
	assert.NoError(t, err)
	assert.True(t, len(fileContent) > 0)
}

func TestApplicabilityScan_CreateConfigFile_VerifyFileWasCreated(t *testing.T) {
	scanner, cleanUp := jas.InitJasTest(t)
	defer cleanUp()
	scannerTempDir, err := jas.CreateScannerTempDirectory(scanner, jasutils.Applicability.String(), 0)
	require.NoError(t, err)
	directCves, indirectCves := results.ExtractCvesFromScanResponse(jas.FakeBasicXrayResults, mockDirectDependencies)
	applicabilityManager := newApplicabilityScanManager(directCves, indirectCves, nil, scanner, false, ApplicabilityScannerType, scannerTempDir)

	currWd, err := coreutils.GetWorkingDirectory()
	assert.NoError(t, err)
	assert.NoError(t, applicabilityManager.createConfigFileForTarget(results.ScanTarget{Target: currWd}))

	defer func() {
		err = os.Remove(applicabilityManager.configFileName)
		assert.NoError(t, err)
	}()

	_, fileNotExistError := os.Stat(applicabilityManager.configFileName)
	assert.NoError(t, fileNotExistError)
	fileContent, err := os.ReadFile(applicabilityManager.configFileName)
	assert.NoError(t, err)
	assert.True(t, len(fileContent) > 0)
}

func TestApplicabilityScan_CreateConfigFile_IndirectCvePaths(t *testing.T) {
	scanner, cleanUp := jas.InitJasTest(t)
	defer cleanUp()
	scannerTempDir, err := jas.CreateScannerTempDirectory(scanner, jasutils.Applicability.String(), 0)
	require.NoError(t, err)
	directCves, indirectCves := results.ExtractCvesFromScanResponse(jas.FakeBasicXrayResults, mockDirectDependencies)
	indirectCvePaths := map[string]catalogServices.IndirectContextualResponse{
		"CVE-2021-1234": {
			PackageVersionKey: xrayutils.PackageVersionKey{Type: "npm", Name: "lodash", Version: "4.17.21", Ecosystem: xrayutils.GenericEcosystem},
			Functions:         []string{"merge"},
			Paths: [][]catalogServices.IndirectContextualPathEntry{
				{
					{PackageVersionKey: xrayutils.PackageVersionKey{Type: "npm", Name: "some-lib", Version: "1.2.3"}, Function: "doStuff"},
					{PackageVersionKey: xrayutils.PackageVersionKey{Type: "npm", Name: "lodash", Version: "4.17.21"}, Function: "merge"},
				},
			},
		},
	}
	applicabilityManager := newApplicabilityScanManager(directCves, indirectCves, indirectCvePaths, scanner, false, ApplicabilityScannerType, scannerTempDir)

	currWd, err := coreutils.GetWorkingDirectory()
	assert.NoError(t, err)
	assert.NoError(t, applicabilityManager.createConfigFileForTarget(results.ScanTarget{Target: currWd}))
	defer func() {
		assert.NoError(t, os.Remove(applicabilityManager.configFileName))
	}()

	fileContent, err := os.ReadFile(applicabilityManager.configFileName)
	assert.NoError(t, err)
	assert.NotContains(t, string(fileContent), "indirect-cve-paths")

	var parsedConfig applicabilityScanConfig
	require.NoError(t, yaml.Unmarshal(fileContent, &parsedConfig))
	require.Len(t, parsedConfig.Scans, 1)
	require.Contains(t, parsedConfig.Scans[0].TransitivePaths, "CVE-2021-1234")
	rawContext := parsedConfig.Scans[0].TransitivePaths["CVE-2021-1234"]

	var cveContext catalogServices.IndirectContextualResponse
	require.NoError(t, json.Unmarshal([]byte(rawContext), &cveContext))
	assert.Equal(t, "lodash", cveContext.Name)
	assert.Equal(t, []string{"merge"}, cveContext.Functions)
	require.Len(t, cveContext.Paths, 1)
	require.Len(t, cveContext.Paths[0], 2)
	assert.Equal(t, "some-lib", cveContext.Paths[0][0].Name)
	assert.Equal(t, "doStuff", cveContext.Paths[0][0].Function)
}

func TestApplicabilityScan_CreateConfigFile_IndirectCvePaths_KeepsFunctionsOnlyResponses(t *testing.T) {
	scanner, cleanUp := jas.InitJasTest(t)
	defer cleanUp()
	scannerTempDir, err := jas.CreateScannerTempDirectory(scanner, jasutils.Applicability.String(), 0)
	require.NoError(t, err)
	directCves, indirectCves := results.ExtractCvesFromScanResponse(jas.FakeBasicXrayResults, mockDirectDependencies)
	indirectCvePaths := map[string]catalogServices.IndirectContextualResponse{
		// A Catalog hit that carries package identity and functions but no paths (exactly the shape Catalog's
		// own client returns on some responses) must still be kept - Analyzer Manager can use the function list.
		"CVE-2021-1234": {
			PackageVersionKey: xrayutils.PackageVersionKey{Type: "npm", Name: "lodash", Version: "4.17.21", Ecosystem: xrayutils.GenericEcosystem},
			Functions:         []string{"merge"},
		},
		// A response with no package identity and no functions carries nothing Analyzer Manager can use, so it
		// must be skipped (and only this one).
		"CVE-2021-9999": {},
	}
	applicabilityManager := newApplicabilityScanManager(directCves, indirectCves, indirectCvePaths, scanner, false, ApplicabilityScannerType, scannerTempDir)

	currWd, err := coreutils.GetWorkingDirectory()
	assert.NoError(t, err)
	assert.NoError(t, applicabilityManager.createConfigFileForTarget(results.ScanTarget{Target: currWd}))
	defer func() {
		assert.NoError(t, os.Remove(applicabilityManager.configFileName))
	}()

	fileContent, err := os.ReadFile(applicabilityManager.configFileName)
	assert.NoError(t, err)

	var parsedConfig applicabilityScanConfig
	require.NoError(t, yaml.Unmarshal(fileContent, &parsedConfig))
	require.Len(t, parsedConfig.Scans, 1)
	require.Contains(t, parsedConfig.Scans[0].TransitivePaths, "CVE-2021-1234")
	assert.NotContains(t, parsedConfig.Scans[0].TransitivePaths, "CVE-2021-9999")

	var cveContext catalogServices.IndirectContextualResponse
	require.NoError(t, json.Unmarshal([]byte(parsedConfig.Scans[0].TransitivePaths["CVE-2021-1234"]), &cveContext))
	assert.Equal(t, "lodash", cveContext.Name)
	assert.Equal(t, []string{"merge"}, cveContext.Functions)
	assert.Empty(t, cveContext.Paths)
}

// TestApplicabilityScan_CreateConfigFile_CatalogIntegration exercises the full pipeline from a real (httptest-mocked)
// Catalog HTTP call through to the written config file, rather than a map the test constructs itself: a Catalog
// error must still let applicability run with the CVE lists and no transitive-paths, and a successful body's
// content must be exactly what lands in transitive-paths.
func TestApplicabilityScan_CreateConfigFile_CatalogIntegration(t *testing.T) {
	scanner, cleanUp := jas.InitJasTest(t)
	defer cleanUp()
	directCves, _ := results.ExtractCvesFromScanResponse(jas.FakeBasicXrayResults, mockDirectDependencies)
	indirectCves := []string{"CVE-2024-1234"}
	bom := &cyclonedx.BOM{Components: &[]cyclonedx.Component{{Name: "lodash", Version: "4.17.21", PackageURL: "pkg:npm/lodash@4.17.21"}}}
	currWd, err := coreutils.GetWorkingDirectory()
	require.NoError(t, err)

	writeConfigFile := func(t *testing.T, indirectCvePaths map[string]catalogServices.IndirectContextualResponse) string {
		scannerTempDir, err := jas.CreateScannerTempDirectory(scanner, jasutils.Applicability.String(), 0)
		require.NoError(t, err)
		applicabilityManager := newApplicabilityScanManager(directCves, indirectCves, indirectCvePaths, scanner, false, ApplicabilityScannerType, scannerTempDir)
		require.NoError(t, applicabilityManager.createConfigFileForTarget(results.ScanTarget{Target: currWd}))
		t.Cleanup(func() {
			assert.NoError(t, os.Remove(applicabilityManager.configFileName))
		})
		fileContent, err := os.ReadFile(applicabilityManager.configFileName)
		require.NoError(t, err)
		return string(fileContent)
	}

	t.Run("catalog HTTP 500 - applicability still runs with CVE lists and no transitive-paths", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer server.Close()

		indirectCvePaths, err := catalogutils.GetIndirectCvePaths(&config.ServerDetails{Url: server.URL + "/"}, "", indirectCves, bom)
		require.Error(t, err)
		assert.Nil(t, indirectCvePaths)

		fileContent := writeConfigFile(t, indirectCvePaths)
		assert.NotContains(t, fileContent, "transitive-paths")

		var parsedConfig applicabilityScanConfig
		require.NoError(t, yaml.Unmarshal([]byte(fileContent), &parsedConfig))
		require.Len(t, parsedConfig.Scans, 1)
		assert.Contains(t, parsedConfig.Scans[0].IndirectCveWhitelist, "CVE-2024-1234")
	})

	t.Run("catalog success - response body lands in transitive-paths", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			require.NoError(t, json.NewEncoder(w).Encode(map[string]catalogServices.IndirectContextualResponse{
				"CVE-2024-1234": {
					PackageVersionKey: xrayutils.PackageVersionKey{Type: "npm", Name: "lodash", Version: "4.17.21", Ecosystem: xrayutils.GenericEcosystem},
					Functions:         []string{"merge"},
				},
			}))
		}))
		defer server.Close()

		indirectCvePaths, err := catalogutils.GetIndirectCvePaths(&config.ServerDetails{Url: server.URL + "/"}, "", indirectCves, bom)
		require.NoError(t, err)
		require.Contains(t, indirectCvePaths, "CVE-2024-1234")

		fileContent := writeConfigFile(t, indirectCvePaths)

		var parsedConfig applicabilityScanConfig
		require.NoError(t, yaml.Unmarshal([]byte(fileContent), &parsedConfig))
		require.Len(t, parsedConfig.Scans, 1)
		require.Contains(t, parsedConfig.Scans[0].TransitivePaths, "CVE-2024-1234")

		var cveContext catalogServices.IndirectContextualResponse
		require.NoError(t, json.Unmarshal([]byte(parsedConfig.Scans[0].TransitivePaths["CVE-2024-1234"]), &cveContext))
		assert.Equal(t, "lodash", cveContext.Name)
		assert.Equal(t, []string{"merge"}, cveContext.Functions)
	})
}

func TestApplicabilityScan_CreateConfigFile_NoIndirectCvePaths(t *testing.T) {
	scanner, cleanUp := jas.InitJasTest(t)
	defer cleanUp()
	scannerTempDir, err := jas.CreateScannerTempDirectory(scanner, jasutils.Applicability.String(), 0)
	require.NoError(t, err)
	directCves, indirectCves := results.ExtractCvesFromScanResponse(jas.FakeBasicXrayResults, mockDirectDependencies)
	applicabilityManager := newApplicabilityScanManager(directCves, indirectCves, nil, scanner, false, ApplicabilityScannerType, scannerTempDir)

	currWd, err := coreutils.GetWorkingDirectory()
	assert.NoError(t, err)
	assert.NoError(t, applicabilityManager.createConfigFileForTarget(results.ScanTarget{Target: currWd}))
	defer func() {
		assert.NoError(t, os.Remove(applicabilityManager.configFileName))
	}()

	fileContent, err := os.ReadFile(applicabilityManager.configFileName)
	assert.NoError(t, err)
	assert.NotContains(t, string(fileContent), "indirect-cve-paths")
	assert.NotContains(t, string(fileContent), "transitive-paths")
}

func TestParseResults_NewApplicabilityStatuses(t *testing.T) {
	testCases := []struct {
		name                          string
		fileName                      string
		expectedResults               int
		expectedApplicabilityStatuses []string
	}{
		{
			name:            "empty results - all cves should get unknown",
			fileName:        "empty-results.sarif",
			expectedResults: 0,
		},
		{
			name:            "applicable cve exist",
			fileName:        "applicable-cve-results.sarif",
			expectedResults: 2,
		},
		{
			name:            "all cves not applicable",
			fileName:        "no-applicable-cves-results.sarif",
			expectedResults: 5,
		},

		{
			name:                          "new applicability statuses",
			fileName:                      "new_ca_status.sarif",
			expectedResults:               5,
			expectedApplicabilityStatuses: []string{"applicable", "undetermined", "not_covered", "missing_context", "not_applicable"},
		},
	}

	// Arrange
	scanner, cleanUp := jas.InitJasTest(t)
	defer cleanUp()
	jfrogAppsConfigForTest, err := jas.CreateJFrogAppsConfig([]string{})
	assert.NoError(t, err)

	scannerTempDir, err := jas.CreateScannerTempDirectory(scanner, string(jasutils.Applicability), 0)
	require.NoError(t, err)
	directCves, indirectCves := results.ExtractCvesFromScanResponse(jas.FakeBasicXrayResults, mockDirectDependencies)
	applicabilityManager := newApplicabilityScanManager(directCves, indirectCves, nil, scanner, false, ApplicabilityScannerType, scannerTempDir)

	// Act
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			applicabilityManager.resultsFileName = filepath.Join(jas.GetTestDataPath(), "applicability-scan", tc.fileName)
			vulnerabilitiesResults, _, innerErr := jas.ReadJasScanRunsFromFile(applicabilityManager.resultsFileName, applicabilityDocsUrlSuffix, scanner.MinSeverity, jfrogAppsConfigForTest.Modules[0].SourceRoot)
			if assert.NoError(t, innerErr) && assert.NotNil(t, vulnerabilitiesResults) {
				assert.Len(t, vulnerabilitiesResults, 1)
				assert.Len(t, vulnerabilitiesResults[0].Results, tc.expectedResults)
				if tc.name == "new applicability statuses" {
					assert.Len(t, vulnerabilitiesResults[0].Tool.Driver.Rules, len(tc.expectedApplicabilityStatuses))
					for i, value := range tc.expectedApplicabilityStatuses {
						assert.Equal(t, value, vulnerabilitiesResults[0].Tool.Driver.Rules[i].Properties.Properties["applicability"])
					}
				}
			}
		})
	}
}

func TestParseResults_TransitivePaths(t *testing.T) {
	scanner, cleanUp := jas.InitJasTest(t)
	defer cleanUp()
	jfrogAppsConfigForTest, err := jas.CreateJFrogAppsConfig([]string{})
	require.NoError(t, err)

	vulnerabilitiesResults, _, err := jas.ReadJasScanRunsFromFile(filepath.Join(jas.GetTestDataPath(), "applicability-scan", "transitive-applicable-results.sarif"), applicabilityDocsUrlSuffix, scanner.MinSeverity, jfrogAppsConfigForTest.Modules[0].SourceRoot)
	require.NoError(t, err)

	applicability := results.GetCveApplicabilityField("CVE-2024-39338", vulnerabilitiesResults)
	require.NotNil(t, applicability)
	assert.Equal(t, jasutils.Applicable.String(), applicability.Status)
	transitivePathsByFile := map[string]string{}
	for _, evidence := range applicability.Evidence {
		transitivePathsByFile[filepath.Base(evidence.File)] = evidence.TransitivePaths
	}
	require.Len(t, transitivePathsByFile, 2)
	assert.Empty(t, transitivePathsByFile["direct.js"])
	assert.JSONEq(t, `{"version": 1, "transitive_paths": [{
		"detected_vulnerable_call": {"package_type": "npm", "package_name": "anilibria-api-wrapper", "package_version": "1.1.0", "function": "getAnilibriaChanges"},
		"transitive_path_to_vulnerable_function": [
			{"package_type": "npm", "package_name": "anilibria-api-wrapper", "package_version": "1.1.0", "function": "getAnilibriaChanges"},
			{"package_type": "npm", "package_name": "axios", "package_version": "1.7.3", "function": "get"}
		]}]}`, transitivePathsByFile["index.js"])
}
