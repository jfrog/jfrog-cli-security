package conversion

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-cli-security/utils/formats"
	"github.com/jfrog/jfrog-cli-security/utils/formats/sarifutils"
	"github.com/jfrog/jfrog-cli-security/utils/formats/violationutils"
	"github.com/jfrog/jfrog-cli-security/utils/jasutils"
	"github.com/jfrog/jfrog-cli-security/utils/results/conversion/sarifparser"
	"github.com/jfrog/jfrog-cli-security/utils/severityutils"
	"github.com/jfrog/jfrog-cli-security/utils/techutils"
	"github.com/jfrog/jfrog-client-go/xray/services"

	testUtils "github.com/jfrog/jfrog-cli-security/tests/utils"
	"github.com/jfrog/jfrog-cli-security/tests/validations"
	"github.com/jfrog/jfrog-cli-security/utils/results"

	"github.com/owenrumney/go-sarif/v3/pkg/report/v210/sarif"
	"github.com/stretchr/testify/assert"
)

var (
	testDataDir = filepath.Join("..", "..", "..", "tests", "testdata", "output")
)

const (
	SimpleJson conversionFormat = "simple-json"
	Sarif      conversionFormat = "sarif"
	Summary    conversionFormat = "summary"
)

type conversionFormat string

func TestConvertResults(t *testing.T) {
	testCases := []struct {
		cmdType             utils.CommandType
		contentFormat       conversionFormat
		expectedContentPath string
	}{
		{
			cmdType:             utils.SourceCode,
			contentFormat:       SimpleJson,
			expectedContentPath: filepath.Join(testDataDir, "audit", "audit_simple_json.json"),
		},
		{
			cmdType:             utils.SourceCode,
			contentFormat:       Sarif,
			expectedContentPath: filepath.Join(testDataDir, "audit", "audit_sarif.json"),
		},
		{
			cmdType:             utils.SourceCode,
			contentFormat:       Summary,
			expectedContentPath: filepath.Join(testDataDir, "audit", "audit_summary.json"),
		},
		{
			cmdType:             utils.DockerImage,
			contentFormat:       SimpleJson,
			expectedContentPath: filepath.Join(testDataDir, "dockerscan", "docker_simple_json.json"),
		},
		{
			cmdType:             utils.DockerImage,
			contentFormat:       Sarif,
			expectedContentPath: filepath.Join(testDataDir, "dockerscan", "docker_sarif.json"),
		},
		{
			cmdType:             utils.DockerImage,
			contentFormat:       Summary,
			expectedContentPath: filepath.Join(testDataDir, "dockerscan", "docker_summary.json"),
		},
	}

	for _, testCase := range testCases {
		t.Run(fmt.Sprintf("%s convert to %s", testCase.cmdType, testCase.contentFormat), func(t *testing.T) {
			var validationParams validations.ValidationParams
			var inputResults *results.SecurityCommandResults
			switch testCase.cmdType {
			case utils.SourceCode:
				inputResults, validationParams = getAuditTestResults(testCase.contentFormat == Summary)
			case utils.DockerImage:
				inputResults, validationParams = getDockerScanTestResults(testCase.contentFormat == Summary)
			default:
				t.Fatalf("Unsupported command type: %s", testCase.cmdType)
			}
			convertor := NewCommandResultsConvertor(ResultConvertParams{IncludeVulnerabilities: true, HasViolationContext: true, IncludeLicenses: true, Pretty: testCase.contentFormat == Sarif})

			switch testCase.contentFormat {
			case SimpleJson:
				validateSimpleJsonConversion(t, testUtils.ReadSimpleJsonResults(t, testCase.expectedContentPath), inputResults, convertor, validationParams)
			case Sarif:
				validateSarifConversion(t, testUtils.ReadSarifResults(t, testCase.expectedContentPath), inputResults, convertor, validationParams)
			case Summary:
				validateSummaryConversion(t, testUtils.ReadSummaryResults(t, testCase.expectedContentPath), inputResults, convertor, validationParams)
			}
		})
	}
}

func TestConvertToSarifCleanViolationScanKeepsRun(t *testing.T) {
	cmdResults := results.NewCommandResults(utils.SourceCode)
	cmdResults.ResultContext = results.ResultContext{GitRepoHttpsCloneUrl: "https://github.com/o/r.git"}
	cmdResults.NewScanResults(results.ScanTarget{Target: t.TempDir()})
	cmdResults.SetViolations(0, violationutils.Violations{})

	report, err := NewCommandResultsConvertor(ResultConvertParams{HasViolationContext: cmdResults.HasViolationContext()}).ConvertToSarif(cmdResults)
	assert.NoError(t, err)
	var violationsRun *sarif.Run
	for _, run := range report.Runs {
		if run.Tool.Driver.Name != nil && *run.Tool.Driver.Name == sarifparser.PolicyEnforcerToolName {
			violationsRun = run
		}
	}
	if assert.NotNil(t, violationsRun, "no violations SARIF run for a clean scan with violation context") {
		assert.Empty(t, violationsRun.Results)
	}
}

func validateSimpleJsonConversion(t *testing.T, expectedResults formats.SimpleJsonResults, inputResults *results.SecurityCommandResults, convertor *CommandResultsConvertor, validationParams validations.ValidationParams) {
	validationParams.Expected = expectedResults

	actualResults, err := convertor.ConvertToSimpleJson(inputResults)
	if !assert.NoError(t, err) {
		return
	}
	validationParams.Actual = actualResults

	validations.ValidateCommandSimpleJsonOutput(t, validationParams)
}

func validateSarifConversion(t *testing.T, expectedResults *sarif.Report, inputResults *results.SecurityCommandResults, convertor *CommandResultsConvertor, validationParams validations.ValidationParams) {
	validationParams.Expected = expectedResults

	actualResults, err := convertor.ConvertToSarif(inputResults)
	if !assert.NoError(t, err) {
		return
	}
	validationParams.Actual = actualResults

	validations.ValidateSarifIssuesCount(t, validationParams, actualResults)
}

func validateSummaryConversion(t *testing.T, expectedResults formats.ResultsSummary, inputResults *results.SecurityCommandResults, convertor *CommandResultsConvertor, validationParams validations.ValidationParams) {
	validationParams.Expected = expectedResults

	actualResults, err := convertor.ConvertToSummary(inputResults)
	if !assert.NoError(t, err) {
		return
	}
	validationParams.Actual = actualResults

	validations.ValidateCommandSummaryOutput(t, validationParams)
}

func getAuditTestResults(unique bool) (*results.SecurityCommandResults, validations.ValidationParams) {
	expected := validations.ValidationParams{
		ExactResultsMatch: true,
		Total:             &validations.TotalCount{Violations: 7, Licenses: 1},
		Violations: &validations.ViolationCount{
			ValidateScan:                &validations.ScanCount{Sca: 3, Sast: 2, Secrets: 2},
			ValidateApplicabilityStatus: &validations.ApplicabilityStatusCount{Applicable: 1, NotCovered: 1},
		},
	}
	if unique {
		// Only count CVE findings, not impacted components
		expected.Total.Vulnerabilities = 8
		expected.Vulnerabilities = &validations.VulnerabilityCount{
			ValidateScan:                &validations.ScanCount{Sca: 4, Iac: 1, Services: 1, Secrets: 2},
			ValidateApplicabilityStatus: &validations.ApplicabilityStatusCount{Applicable: 1, NotApplicable: 2, NotCovered: 1},
		}
	} else {
		// Count all findings (pair of issueId+impactedComponent)
		expected.Total.Vulnerabilities = 9
		expected.Vulnerabilities = &validations.VulnerabilityCount{
			ValidateScan:                &validations.ScanCount{Sca: 5, Iac: 1, Services: 1, Secrets: 2},
			ValidateApplicabilityStatus: &validations.ApplicabilityStatusCount{Applicable: 1, NotApplicable: 3, NotCovered: 1},
		}
	}
	// Create basic command results to be converted to different formats
	cmdResults := results.NewCommandResults(utils.SourceCode)
	cmdResults.SetEntitledForJas(true).SetXrayVersion("3.107.13").SetXscVersion("1.12.5").SetMultiScanId("7d5e4733-3f93-11ef-8147-e610d09d7daa")
	npmTargetResults := cmdResults.NewScanResults(results.ScanTarget{Target: filepath.Join("Users", "user", "project-with-issues"), Technologies: []techutils.Technology{techutils.Npm}}).SetDescriptors(filepath.Join("Users", "user", "project-with-issues", "package.json"))
	// SCA scan results
	npmTargetResults.ScaScanResults(0, services.ScanResponse{
		ScanId: "711851ce-68c4-4dfd-7afb-c29737ebcb96",
		Vulnerabilities: []services.Vulnerability{
			{
				Cves: []services.Cve{{
					Id: "CVE-2024-39249",
				}},
				Summary:  "Async vulnerable to ReDoS",
				Severity: severityutils.Unknown.String(),
				Components: map[string]services.Component{
					"npm://async:3.2.4": {
						ImpactPaths: [][]services.ImpactPathNode{{
							{ComponentId: "npm://froghome:1.0.0"},
							{ComponentId: "npm://jake:10.8.7"},
							{ComponentId: "npm://async:3.2.4"},
						}},
					},
				},
				IssueId: "XRAY-609848",
				ExtendedInformation: &services.ExtendedInformation{
					ShortDescription:      "ReDoS in Async may lead to denial of service while parsing",
					JfrogResearchSeverity: "Low",
					JfrogResearchSeverityReasons: []services.JfrogResearchSeverityReason{
						{Name: "The reported CVSS was either wrongly calculated", Description: "The reported CVSS does not reflect the severity of the vulnerability", IsPositive: true},
					},
				},
				References: []string{"https://github.com/zunak/CVE-2024-39249", "https://nvd.nist.gov/vuln/detail/CVE-2024-39249"},
			},
			{
				Cves: []services.Cve{{
					Id:          "CVE-2020-8203",
					CvssV2Score: "5.8",
					CvssV3Score: "7.4",
				}},
				Summary:  "Code Injection",
				Severity: severityutils.High.String(),
				Components: map[string]services.Component{
					"npm://lodash:4.17.0": {
						ImpactPaths: [][]services.ImpactPathNode{{
							{ComponentId: "npm://froghome:1.0.0"},
							{ComponentId: "npm://lodash:4.17.0"},
						}},
						FixedVersions: []string{"[4.17.19]"},
					},
					"npm://ejs:3.1.6": {
						ImpactPaths: [][]services.ImpactPathNode{{
							{ComponentId: "npm://froghome:1.0.0"},
							{ComponentId: "npm://lodash:4.17.0"},
							{ComponentId: "npm://ejs:3.1.6"},
						}},
						FixedVersions: []string{"[3.1.7]"},
					},
				},
				IssueId:             "XRAY-114089",
				ExtendedInformation: &services.ExtendedInformation{JfrogResearchSeverity: "Low"},
			},
			{
				Cves: []services.Cve{{
					Id: "CVE-2018-16487",
				}},
				Summary:  "Prototype Pollution",
				Severity: severityutils.Medium.String(),
				Components: map[string]services.Component{
					"npm://lodash:4.17.0": {
						ImpactPaths: [][]services.ImpactPathNode{{
							{ComponentId: "npm://froghome:1.0.0"},
							{ComponentId: "npm://lodash:4.17.0"},
						}},
						FixedVersions: []string{"[4.17.11]"},
					},
				},
				IssueId:             "XRAY-75300",
				ExtendedInformation: &services.ExtendedInformation{Remediation: "Some remediation"},
			},
			{
				Cves: []services.Cve{{
					Id: "CVE-2018-3721",
				}},
				Summary:  "Improperly Controlled Modification of Object",
				Severity: severityutils.Medium.String(),
				Components: map[string]services.Component{
					"npm://lodash:4.17.0": {
						ImpactPaths: [][]services.ImpactPathNode{{
							{ComponentId: "npm://froghome:1.0.0"},
							{ComponentId: "npm://lodash:4.17.0"},
						}},
						FixedVersions: []string{"[4.17.5]"},
					},
				},
				IssueId: "XRAY-72918",
			},
		},
		Violations: []services.Violation{
			{
				ViolationType: violationutils.ScaViolationTypeSecurity.String(),
				Cves: []services.Cve{{
					Id: "CVE-2024-39249",
				}},
				Summary:  "Async vulnerable to ReDoS",
				Severity: severityutils.Unknown.String(),
				Components: map[string]services.Component{
					"npm://async:3.2.4": {
						ImpactPaths: [][]services.ImpactPathNode{{
							{ComponentId: "npm://froghome:1.0.0"},
							{ComponentId: "npm://jake:10.8.7"},
							{ComponentId: "npm://async:3.2.4"},
						}},
					},
				},
				WatchName:           "security-watch",
				Policies:            []services.Policy{{Policy: "npm-security"}},
				IssueId:             "XRAY-609848",
				ExtendedInformation: &services.ExtendedInformation{JfrogResearchSeverity: "Low"},
			},
			{
				ViolationType: violationutils.ScaViolationTypeSecurity.String(),
				Cves: []services.Cve{{
					Id: "CVE-2018-3721",
				}},
				Summary:  "Improperly Controlled Modification of Object",
				Severity: severityutils.Medium.String(),
				Components: map[string]services.Component{
					"npm://lodash:4.17.0": {
						ImpactPaths: [][]services.ImpactPathNode{{
							{ComponentId: "npm://froghome:1.0.0"},
							{ComponentId: "npm://lodash:4.17.0"},
						}},
						FixedVersions: []string{"[4.17.5]"},
					},
				},
				WatchName: "security-watch",
				Policies:  []services.Policy{{Policy: "npm-security"}},
				IssueId:   "XRAY-72918",
			},
			{
				ViolationType: violationutils.ScaViolationTypeLicense.String(),
				LicenseKey:    "MIT",
				LicenseName:   "MIT full name",
				Severity:      severityutils.High.String(),
				Components: map[string]services.Component{
					"npm://lodash:4.17.0": {
						ImpactPaths: [][]services.ImpactPathNode{{
							{ComponentId: "npm://froghome:1.0.0"},
							{ComponentId: "npm://lodash:4.17.0"},
						}},
					},
				},
				WatchName: "license-watch",
				Policies:  []services.Policy{{Policy: "npm-license"}},
				IssueId:   "MIT",
			},
		},
		Licenses: []services.License{
			{
				Key:  "MIT",
				Name: "MIT full name",
				Components: map[string]services.Component{
					"npm://lodash:4.17.0": {
						ImpactPaths: [][]services.ImpactPathNode{{
							{ComponentId: "npm://froghome:1.0.0"},
							{ComponentId: "npm://lodash:4.17.0"},
						}},
					},
				},
			},
		},
		ScannedStatus: "completed",
	})
	// Contextual analysis scan results
	npmTargetResults.AddApplicabilityScanResults(0,
		&sarif.Run{
			Tool: &sarif.Tool{
				Driver: sarifutils.CreateDummyDriver(validations.ContextualAnalysisToolName,
					validations.CreateDummyApplicabilityRule("CVE-2024-39249", "applicable"),
					validations.CreateDummyApplicabilityRule("CVE-2018-16487", "not_applicable"),
					validations.CreateDummyApplicabilityRule("CVE-2020-8203", "not_applicable"),
					validations.CreateDummyApplicabilityRule("CVE-2018-3721", "not_covered"),
				),
			},
			Invocations: []*sarif.Invocation{sarif.NewInvocation().WithWorkingDirectory(sarif.NewSimpleArtifactLocation(filepath.Join("Users", "user", "project-with-issues")))},
			Results: []*sarif.Result{
				validations.CreateDummyApplicableResults("CVE-2024-39249", formats.Location{File: filepath.ToSlash(filepath.Join("Users", "user", "project-with-issues", "file-A")), StartLine: 1, StartColumn: 2, EndLine: 3, EndColumn: 4, Snippet: "snippet"}),
				validations.CreateDummyApplicableResults("CVE-2024-39249", formats.Location{File: filepath.ToSlash(filepath.Join("Users", "user", "project-with-issues", "file-B")), StartLine: 1, StartColumn: 2, EndLine: 3, EndColumn: 4, Snippet: "snippet2"}),
				// Not Applicable result = remediation location, not a finding add for test confirmation
				validations.CreateDummyApplicableResults("CVE-2018-16487", formats.Location{File: filepath.ToSlash(filepath.Join("Users", "user", "project-with-issues", "file-C")), StartLine: 1, StartColumn: 2, EndLine: 3, EndColumn: 4, Snippet: "snippet3"}),
			},
		},
	)
	// Iac scan results
	npmTargetResults.AddJasScanResults(jasutils.IaC,
		[]*sarif.Run{{
			Tool:        &sarif.Tool{Driver: sarifutils.CreateDummyDriver(validations.IacToolName, validations.CreateDummyJasRule("aws_cloudfront_tls_only"))},
			Invocations: []*sarif.Invocation{sarif.NewInvocation().WithWorkingDirectory(sarif.NewSimpleArtifactLocation(filepath.Join("Users", "user", "project-with-issues")))},
			Results: []*sarif.Result{
				validations.CreateDummyJasResult("aws_cloudfront_tls_only", severityutils.LevelError, formats.Location{File: filepath.Join("Users", "user", "project-with-issues", "req_sw_terraform_aws_cloudfront_tls_only.tf"), StartLine: 2, StartColumn: 1, EndLine: 21, EndColumn: 1, Snippet: "viewer_protocol_policy..."}),
			},
		}},
		// No Violations
		[]*sarif.Run{}, 0,
	)
	// Services scan results
	npmTargetResults.AddJasScanResults(jasutils.Services,
		[]*sarif.Run{{
			Tool:        &sarif.Tool{Driver: sarifutils.CreateDummyDriver(validations.ServicesToolName, validations.CreateDummyJasRule("GITHUB-ACTIONS-permissions-write-all"))},
			Invocations: []*sarif.Invocation{sarif.NewInvocation().WithWorkingDirectory(sarif.NewSimpleArtifactLocation(filepath.Join("Users", "user", "project-with-issues")))},
			Results: []*sarif.Result{
				validations.CreateDummyJasResult("GITHUB-ACTIONS-permissions-write-all", severityutils.LevelError, formats.Location{File: filepath.Join("Users", "user", "project-with-issues", ".github", "workflows", "services.yml"), StartLine: 10, StartColumn: 1, EndLine: 10, EndColumn: 20, Snippet: "permissions: write-all"}),
			},
		}},
		// No Violations
		[]*sarif.Run{}, 0,
	)
	// Secrets scan results
	npmTargetResults.AddJasScanResults(jasutils.Secrets,
		[]*sarif.Run{{
			Tool:        &sarif.Tool{Driver: sarifutils.CreateDummyDriver(validations.SecretsToolName, validations.CreateDummyJasRule("REQ.SECRET.KEYS"))},
			Invocations: []*sarif.Invocation{sarif.NewInvocation().WithWorkingDirectory(sarif.NewSimpleArtifactLocation(filepath.Join("Users", "user", "project-with-issues")))},
			Results: []*sarif.Result{
				validations.CreateDummySecretResult("REQ.SECRET.KEYS", jasutils.Active, "active token", formats.Location{File: filepath.Join("Users", "user", "project-with-issues", "fake-creds.txt"), StartLine: 2, StartColumn: 1, EndLine: 2, EndColumn: 11, Snippet: "Sqc************"}),
				validations.CreateDummySecretResult("REQ.SECRET.KEYS", jasutils.NotAToken, "", formats.Location{File: filepath.Join("Users", "user", "project-with-issues", "dir", "server.js"), StartLine: 3, StartColumn: 1, EndLine: 3, EndColumn: 11, Snippet: "gho************"}),
			},
		}},
		[]*sarif.Run{{
			Tool:        &sarif.Tool{Driver: sarifutils.CreateDummyDriver(validations.SecretsToolName, validations.CreateDummyJasRule("REQ.SECRET.KEYS"))},
			Invocations: []*sarif.Invocation{sarif.NewInvocation().WithWorkingDirectory(sarif.NewSimpleArtifactLocation(filepath.Join("Users", "user", "project-with-issues")))},
			Results: []*sarif.Result{
				validations.CreateDummySecretViolationResult("REQ.SECRET.KEYS", jasutils.Active, "active token", "watch", "sec-violation-1", []string{"policy"}, formats.Location{File: filepath.Join("Users", "user", "project-with-issues", "fake-creds.txt"), StartLine: 2, StartColumn: 1, EndLine: 2, EndColumn: 11, Snippet: "Sqc************"}),
				validations.CreateDummySecretViolationResult("REQ.SECRET.KEYS", jasutils.NotAToken, "", "watch", "sec-violation-2", []string{"policy"}, formats.Location{File: filepath.Join("Users", "user", "project-with-issues", "server.js"), StartLine: 3, StartColumn: 1, EndLine: 3, EndColumn: 11, Snippet: "gho************"}),
			},
		}}, 0,
	)
	// Sast scan results
	npmTargetResults.AddJasScanResults(jasutils.Sast,
		// No Vulnerabilities
		[]*sarif.Run{{
			Tool:        &sarif.Tool{Driver: sarifutils.CreateDummyDriver(validations.SastToolName, validations.CreateDummyJasRule("aws_cloudfront_tls_only"))},
			Invocations: []*sarif.Invocation{sarif.NewInvocation().WithWorkingDirectory(sarif.NewSimpleArtifactLocation(filepath.Join("Users", "user", "project-with-issues")))},
		}},
		[]*sarif.Run{{
			Tool:        &sarif.Tool{Driver: sarifutils.CreateDummyDriver(validations.SastToolName, validations.CreateDummyJasRule("js-template-injection", "73"), validations.CreateDummyJasRule("js-insecure-random", "338"))},
			Invocations: []*sarif.Invocation{sarif.NewInvocation().WithWorkingDirectory(sarif.NewSimpleArtifactLocation(filepath.Join("Users", "user", "project-with-issues")))},
			Results: []*sarif.Result{
				validations.CreateDummySastViolationResult("js-insecure-random", severityutils.LevelNote, "watch", "sast-violation-1", []string{"policy", "policy2"}, formats.Location{File: filepath.Join("Users", "user", "project-with-issues", "public", "js", "bootstrap.bundle.js"), StartLine: 136, StartColumn: 22, EndLine: 136, EndColumn: 35, Snippet: "Math.random()"}),
				validations.CreateDummySastViolationResult("js-template-injection", severityutils.LevelError, "watch", "sast-violation-2", []string{"policy", "policy2"}, formats.Location{File: filepath.Join("Users", "user", "project-with-issues", "server.js"), StartLine: 26, StartColumn: 28, EndLine: 26, EndColumn: 37, Snippet: "req.query"},
					[]formats.Location{
						{File: "server.js", StartLine: 27, StartColumn: 28, EndLine: 26, EndColumn: 31, Snippet: "req"},
						{File: "server.js", StartLine: 26, StartColumn: 28, EndLine: 26, EndColumn: 37, Snippet: "req.query"},
					},
				),
			},
		}},
		0,
	)
	// Violations
	cmdResults.ResultContext = results.ResultContext{
		IncludeVulnerabilities: true,
		IncludeLicenses:        true,
		Watches:                []string{"security-watch", "license-watch"},
	}
	cmdResults.SetViolations(0, violationutils.Violations{
		Sca: []violationutils.CveViolation{
			{
				ScaViolation: violationutils.ScaViolation{
					Violation: violationutils.Violation{
						Watch:         "security-watch",
						ViolationType: violationutils.CveViolationType,
						Policies:      []violationutils.Policy{{PolicyName: "npm-security"}},
						ViolationId:   "XRAY-609848",
						Severity:      severityutils.Unknown,
					},
					ImpactedComponent: &cyclonedx.Component{
						BOMRef:     "pkg:npm/async@3.2.4",
						PackageURL: "pkg:npm/async@3.2.4",
					},
					ImpactPaths: [][]formats.ComponentRow{{
						{Name: "froghome", Version: "1.0.0"},
						{Name: "jake", Version: "10.8.7", PreferredLocation: &formats.Location{File: "package.json"}},
						{Name: "async", Version: "3.2.4"},
					}},
					DirectComponents: []formats.ComponentRow{
						{Name: "jake", Version: "10.8.7", PreferredLocation: &formats.Location{File: "package.json"}},
					},
				},
				ContextualAnalysis: &formats.Applicability{
					Status:             jasutils.Applicable.String(),
					ScannerDescription: "The Scanner checks for CVE-2024-39249",
					Evidence: []formats.Evidence{
						{Location: formats.Location{File: "file-A", StartLine: 1, StartColumn: 2, EndLine: 3, EndColumn: 4, Snippet: "snippet"}, Reason: "ca msg"},
						{Location: formats.Location{File: "file-B", StartLine: 1, StartColumn: 2, EndLine: 3, EndColumn: 4, Snippet: "snippet2"}, Reason: "ca msg"},
					},
				},
				CveVulnerability: cyclonedx.Vulnerability{
					BOMRef:      "CVE-2024-39249",
					ID:          "XRAY-609848",
					Description: "Async vulnerable to ReDoS",
					Ratings: &[]cyclonedx.VulnerabilityRating{
						{Source: &cyclonedx.Source{Name: "Xray"}, Severity: cyclonedx.SeverityUnknown},
					},
				},
				JfrogResearchInformation: &formats.JfrogResearchInformation{SeverityDetails: formats.SeverityDetails{Severity: "Low"}},
			},
			{
				ScaViolation: violationutils.ScaViolation{
					Violation: violationutils.Violation{
						Watch:         "security-watch",
						ViolationType: violationutils.CveViolationType,
						Policies:      []violationutils.Policy{{PolicyName: "npm-security"}},
						ViolationId:   "98yhnmju7654rfvbnj",
						Severity:      severityutils.Medium,
					},
					ImpactedComponent: &cyclonedx.Component{
						BOMRef:     "pkg:npm/lodash@4.17.0",
						PackageURL: "pkg:npm/lodash@4.17.0",
					},
					ImpactPaths: [][]formats.ComponentRow{{
						{Name: "froghome", Version: "1.0.0"},
						{Name: "lodash", Version: "4.17.0", PreferredLocation: &formats.Location{File: "package.json"}},
					}},
					DirectComponents: []formats.ComponentRow{
						{Name: "lodash", Version: "4.17.0", PreferredLocation: &formats.Location{File: "package.json"}},
					},
				},
				ContextualAnalysis: &formats.Applicability{
					Status:             jasutils.NotCovered.String(),
					ScannerDescription: "The Scanner checks for CVE-2018-3721",
				},
				FixedVersions: &[]cyclonedx.AffectedVersions{
					{Version: "[4.17.5]", Status: cyclonedx.VulnerabilityStatusNotAffected},
				},
				CveVulnerability: cyclonedx.Vulnerability{
					BOMRef:      "CVE-2018-3721",
					ID:          "XRAY-72918",
					Description: "Improperly Controlled Modification of Object",
					Ratings: &[]cyclonedx.VulnerabilityRating{
						{Source: &cyclonedx.Source{Name: "Xray"}, Severity: cyclonedx.SeverityMedium},
					},
				},
			},
		},
		License: []violationutils.LicenseViolation{
			{
				LicenseKey:  "MIT",
				LicenseName: "MIT full name",
				ScaViolation: violationutils.ScaViolation{
					Violation: violationutils.Violation{
						Watch:         "license-watch",
						ViolationType: violationutils.LicenseViolationType,
						Policies:      []violationutils.Policy{{PolicyName: "npm-license"}},
						ViolationId:   "12ee2e134edqwe234",
						Severity:      severityutils.High,
					},
					ImpactedComponent: &cyclonedx.Component{
						BOMRef:     "pkg:npm/lodash@4.17.0",
						PackageURL: "pkg:npm/lodash@4.17.0",
					},
					ImpactPaths: [][]formats.ComponentRow{{
						{Name: "froghome", Version: "1.0.0"},
						{Name: "lodash", Version: "4.17.0", PreferredLocation: &formats.Location{File: "package.json"}},
					}},
					DirectComponents: []formats.ComponentRow{
						{Name: "lodash", Version: "4.17.0", PreferredLocation: &formats.Location{File: "package.json"}},
					},
				},
			},
		},
		Secrets: []violationutils.JasViolation{
			{
				Violation: violationutils.Violation{
					Watch:         "watch",
					ViolationType: violationutils.SecretsViolationType,
					Policies:      []violationutils.Policy{{PolicyName: "policy"}},
					ViolationId:   "sec-violation-1",
					Severity:      severityutils.High,
				},
				Rule:     validations.CreateDummyJasRule("REQ.SECRET.KEYS"),
				Result:   validations.CreateDummySecretViolationResult("REQ.SECRET.KEYS", jasutils.Active, "active token", "watch", "sec-violation-1", []string{"policy"}, formats.Location{File: "fake-creds.txt", StartLine: 2, StartColumn: 1, EndLine: 2, EndColumn: 11, Snippet: "Sqc************"}),
				Location: validations.CreateDummyLocation(formats.Location{File: "fake-creds.txt", StartLine: 2, StartColumn: 1, EndLine: 2, EndColumn: 11, Snippet: "Sqc************"}),
			},
			{
				Violation: violationutils.Violation{
					Watch:         "watch",
					ViolationType: violationutils.SecretsViolationType,
					Policies:      []violationutils.Policy{{PolicyName: "policy"}},
					ViolationId:   "sec-violation-2",
					Severity:      severityutils.Medium,
				},
				Rule:     validations.CreateDummyJasRule("REQ.SECRET.KEYS"),
				Result:   validations.CreateDummySecretViolationResult("REQ.SECRET.KEYS", jasutils.NotAToken, "", "watch", "sec-violation-2", []string{"policy"}, formats.Location{File: "server.js", StartLine: 3, StartColumn: 1, EndLine: 3, EndColumn: 11, Snippet: "gho************"}),
				Location: validations.CreateDummyLocation(formats.Location{File: "server.js", StartLine: 3, StartColumn: 1, EndLine: 3, EndColumn: 11, Snippet: "gho************"}),
			},
		},
		Sast: []violationutils.JasViolation{
			{
				Violation: violationutils.Violation{
					Watch:         "watch",
					ViolationType: violationutils.SastViolationType,
					Policies:      []violationutils.Policy{{PolicyName: "policy"}, {PolicyName: "policy2"}},
					ViolationId:   "sast-violation-1",
					Severity:      severityutils.Low,
				},
				Rule:     validations.CreateDummyJasRule("js-insecure-random", "338"),
				Result:   validations.CreateDummySastViolationResult("js-insecure-random", severityutils.LevelNote, "watch", "sast-violation-1", []string{"policy", "policy2"}, formats.Location{File: filepath.Join("public", "js", "bootstrap.bundle.js"), StartLine: 136, StartColumn: 22, EndLine: 136, EndColumn: 35, Snippet: "Math.random()"}),
				Location: validations.CreateDummyLocation(formats.Location{File: filepath.Join("public", "js", "bootstrap.bundle.js"), StartLine: 136, StartColumn: 22, EndLine: 136, EndColumn: 35, Snippet: "Math.random()"}),
			},
			{
				Violation: violationutils.Violation{
					Watch:         "watch",
					ViolationType: violationutils.SastViolationType,
					Policies:      []violationutils.Policy{{PolicyName: "policy"}, {PolicyName: "policy2"}},
					ViolationId:   "sast-violation-2",
					Severity:      severityutils.High,
				},
				Rule: validations.CreateDummyJasRule("js-template-injection", "73"),
				Result: validations.CreateDummySastViolationResult("js-template-injection", severityutils.LevelError, "watch", "sast-violation-2", []string{"policy", "policy2"}, formats.Location{File: "server.js", StartLine: 26, StartColumn: 28, EndLine: 26, EndColumn: 37, Snippet: "req.query"},
					// Code flow locations
					[]formats.Location{
						{File: "server.js", StartLine: 27, StartColumn: 28, EndLine: 26, EndColumn: 31, Snippet: "req"},
						{File: "server.js", StartLine: 26, StartColumn: 28, EndLine: 26, EndColumn: 37, Snippet: "req.query"},
					},
				),
				Location: validations.CreateDummyLocation(formats.Location{File: "server.js", StartLine: 26, StartColumn: 28, EndLine: 26, EndColumn: 37, Snippet: "req.query"}),
			},
		},
	})
	return cmdResults, expected
}

func getDockerScanTestResults(unique bool) (*results.SecurityCommandResults, validations.ValidationParams) {
	expected := validations.ValidationParams{
		ExactResultsMatch: true,
		Total:             &validations.TotalCount{Violations: 2},
		Violations: &validations.ViolationCount{
			ValidateScan:                &validations.ScanCount{Sca: 1, Secrets: 1},
			ValidateApplicabilityStatus: &validations.ApplicabilityStatusCount{Applicable: 1, Inactive: 1},
		},
	}
	if unique {
		// Only count CVE findings, not impacted components
		expected.Total.Vulnerabilities = 3
		expected.Vulnerabilities = &validations.VulnerabilityCount{
			ValidateScan:                &validations.ScanCount{Sca: 2, Secrets: 1},
			ValidateApplicabilityStatus: &validations.ApplicabilityStatusCount{Applicable: 1, Undetermined: 1, Inactive: 1},
		}
	} else {
		// Count all findings (pair of issueId+impactedComponent)
		expected.Total.Vulnerabilities = 4
		expected.Vulnerabilities = &validations.VulnerabilityCount{
			ValidateScan:                &validations.ScanCount{Sca: 3, Secrets: 1},
			ValidateApplicabilityStatus: &validations.ApplicabilityStatusCount{Applicable: 1, Undetermined: 2, Inactive: 1},
		}
	}
	// Create basic command results to be converted to different formats
	cmdResults := results.NewCommandResults(utils.DockerImage)
	cmdResults.SetEntitledForJas(true).SetXrayVersion("3.107.13").SetXscVersion("1.12.5").SetMultiScanId("7d5e4733-3f93-11ef-8147-e610d09d7daa")
	dockerImageTarget := cmdResults.NewScanResults(results.ScanTarget{Target: filepath.Join("temp", "folders", "T", "jfrog.cli.temp.-11-11", "image.tar"), Name: "platform.jfrog.io/swamp-docker/swamp:latest", Technologies: []techutils.Technology{techutils.Oci}})
	// SCA scan results
	dockerImageTarget.ScaScanResults(0, services.ScanResponse{
		ScanId: "27da9106-88ea-416b-799b-bc7d15783473",
		Vulnerabilities: []services.Vulnerability{
			{
				Cves: []services.Cve{{
					Id: "CVE-2024-6119",
				}},
				Summary:  "Issue summary",
				Severity: severityutils.Unknown.String(),
				Components: map[string]services.Component{
					"deb://debian:bookworm:libssl3:3.0.13-1~deb12u1": {
						ImpactPaths: [][]services.ImpactPathNode{{
							{ComponentId: "docker://platform.jfrog.io/swamp-docker/swamp:latest"},
							{
								ComponentId: "generic://sha256:f21c087a3964a446bce1aa4e3ec7cf82020dd77ad14f1cf4ea49cbb32eda1595/sha256__f21c087a3964a446bce1aa4e3ec7cf82020dd77ad14f1cf4ea49cbb32eda1595.tar",
								FullPath:    "sha256__f21c087a3964a446bce1aa4e3ec7cf82020dd77ad14f1cf4ea49cbb32eda1595.tar",
							},
							{
								ComponentId: "deb://debian:bookworm:libssl3:3.0.13-1~deb12u1",
								FullPath:    "libssl3:3.0.13-1~deb12u1",
							},
						}},
					},
				},
				IssueId:             "XRAY-632747",
				ExtendedInformation: &services.ExtendedInformation{JfrogResearchSeverity: "Medium"},
			},
			{
				Cves: []services.Cve{{
					Id: "CVE-2024-38428",
				}},
				Summary:  "Interpretation Conflict",
				Severity: severityutils.Critical.String(),
				Components: map[string]services.Component{
					"deb://debian:bookworm:libssl3:3.0.13-1~deb12u1": {
						ImpactPaths: [][]services.ImpactPathNode{{
							{ComponentId: "docker://platform.jfrog.io/swamp-docker/swamp:latest"},
							{
								ComponentId: "generic://sha256:f21c087a3964a446bce1aa4e3ec7cf82020dd77ad14f1cf4ea49cbb32eda1595/sha256__f21c087a3964a446bce1aa4e3ec7cf82020dd77ad14f1cf4ea49cbb32eda1595.tar",
								FullPath:    "sha256__f21c087a3964a446bce1aa4e3ec7cf82020dd77ad14f1cf4ea49cbb32eda1595.tar",
							},
							{
								ComponentId: "deb://debian:bookworm:libssl3:3.0.13-1~deb12u1",
								FullPath:    "libssl3:3.0.13-1~deb12u1",
							},
						}},
					},
					"deb://debian:bookworm:openssl:3.0.13-1~deb12u1": {
						ImpactPaths: [][]services.ImpactPathNode{{
							{ComponentId: "docker://platform.jfrog.io/swamp-docker/swamp:latest"},
							{
								ComponentId: "generic://sha256:f21c087a3964a446bce1aa4e3ec7cf82020dd77ad14f1cf4ea49cbb32eda1595/sha256__f21c087a3964a446bce1aa4e3ec7cf82020dd77ad14f1cf4ea49cbb32eda1595.tar",
								FullPath:    "sha256__f21c087a3964a446bce1aa4e3ec7cf82020dd77ad14f1cf4ea49cbb32eda1595.tar",
							},
							{
								ComponentId: "deb://debian:bookworm:openssl:3.0.13-1~deb12u1",
								FullPath:    "openssl:3.0.13-1~deb12u1",
							},
						}},
						FixedVersions: []string{"[3.0.14-1~deb12u2]"},
					},
				},
				IssueId:             "XRAY-606103",
				ExtendedInformation: &services.ExtendedInformation{JfrogResearchSeverity: "Critical"},
			},
		},
		Violations: []services.Violation{
			{
				ViolationType: violationutils.ScaViolationTypeSecurity.String(),
				Cves: []services.Cve{{
					Id: "CVE-2024-6119",
				}},
				Summary:  "Issue summary",
				Severity: severityutils.Unknown.String(),
				Components: map[string]services.Component{
					"deb://debian:bookworm:libssl3:3.0.13-1~deb12u1": {
						ImpactPaths: [][]services.ImpactPathNode{{
							{ComponentId: "docker://platform.jfrog.io/swamp-docker/swamp:latest"},
							{
								ComponentId: "generic://sha256:f21c087a3964a446bce1aa4e3ec7cf82020dd77ad14f1cf4ea49cbb32eda1595/sha256__f21c087a3964a446bce1aa4e3ec7cf82020dd77ad14f1cf4ea49cbb32eda1595.tar",
								FullPath:    "sha256__f21c087a3964a446bce1aa4e3ec7cf82020dd77ad14f1cf4ea49cbb32eda1595.tar",
							},
							{
								ComponentId: "deb://debian:bookworm:libssl3:3.0.13-1~deb12u1",
								FullPath:    "libssl3:3.0.13-1~deb12u1",
							},
						}},
					},
				},
				IssueId:             "XRAY-632747",
				ExtendedInformation: &services.ExtendedInformation{JfrogResearchSeverity: "Medium"},
				WatchName:           "security-watch",
				Policies:            []services.Policy{{Policy: "debian-security"}},
			},
		},
		ScannedStatus: "completed",
	})
	// Contextual analysis scan results
	dockerImageTarget.AddApplicabilityScanResults(0,
		&sarif.Run{
			Tool: &sarif.Tool{
				Driver: sarifutils.CreateDummyDriver(validations.ContextualAnalysisToolName,
					validations.CreateDummyApplicabilityRule("CVE-2024-6119", "applicable"),
					validations.CreateDummyApplicabilityRule("CVE-2024-38428", "undetermined"),
				),
			},
			Invocations: []*sarif.Invocation{sarif.NewInvocation().WithWorkingDirectory(sarif.NewSimpleArtifactLocation(filepath.Join("temp", "folders", "T", "jfrog.cli.temp.-11-11")))},
			Results:     []*sarif.Result{validations.CreateDummyApplicableResults("CVE-2024-6119", formats.Location{File: "file://usr/local/bin/node", StartLine: 1, StartColumn: 1})},
		},
	)
	// Secrets scan results
	dockerImageTarget.AddJasScanResults(jasutils.Secrets,
		[]*sarif.Run{{
			Tool:        &sarif.Tool{Driver: sarifutils.CreateDummyDriver(validations.SecretsToolName, validations.CreateDummyJasRule("REQ.SECRET.GENERIC.CODE"))},
			Invocations: []*sarif.Invocation{sarif.NewInvocation().WithWorkingDirectory(sarif.NewSimpleArtifactLocation(filepath.Join("temp", "folders", "T", "jfrog.cli.temp.-11-11")))},
			Results: []*sarif.Result{
				validations.CreateDummySecretResult("REQ.SECRET.GENERIC.CODE", jasutils.Inactive, "expired", formats.Location{File: filepath.Join("temp", "folders", "T", "tmpsfyn_3d1", "unpacked", "sha256", "9e88ea9de1b44baba5e96a79e33e4af64334b2bf129e838e12f6dae71b5c86f0", "usr", "src", "app", "server", "index.js"), StartLine: 5, StartColumn: 7, EndLine: 5, EndColumn: 57, Snippet: "tok************"}),
			},
		}},
		[]*sarif.Run{{
			Tool:        &sarif.Tool{Driver: sarifutils.CreateDummyDriver(validations.SecretsToolName, validations.CreateDummyJasRule("REQ.SECRET.GENERIC.CODE"))},
			Invocations: []*sarif.Invocation{sarif.NewInvocation().WithWorkingDirectory(sarif.NewSimpleArtifactLocation(filepath.Join("temp", "folders", "T", "jfrog.cli.temp.-11-11")))},
			Results: []*sarif.Result{
				validations.CreateDummySecretViolationResult("REQ.SECRET.GENERIC.CODE", jasutils.Inactive, "expired", "watch", "sec-violation-1", []string{"policy"}, formats.Location{File: filepath.Join("temp", "folders", "T", "tmpsfyn_3d1", "unpacked", "sha256", "9e88ea9de1b44baba5e96a79e33e4af64334b2bf129e838e12f6dae71b5c86f0", "usr", "src", "app", "server", "index.js"), StartLine: 5, StartColumn: 7, EndLine: 5, EndColumn: 57, Snippet: "tok************"}),
			},
		}}, 0,
	)
	// Violations
	cmdResults.ResultContext = results.ResultContext{
		IncludeVulnerabilities: true,
		Watches:                []string{"security-watch"},
	}
	cmdResults.SetViolations(0, violationutils.Violations{
		Sca: []violationutils.CveViolation{
			{
				ScaViolation: violationutils.ScaViolation{
					Violation: violationutils.Violation{
						Watch:         "security-watch",
						ViolationType: violationutils.CveViolationType,
						Policies:      []violationutils.Policy{{PolicyName: "debian-security"}},
						ViolationId:   "XRAY-632747",
						Severity:      severityutils.Unknown,
					},
					ImpactedComponent: &cyclonedx.Component{
						BOMRef:     "pkg:deb/debian/bookworm/libssl3@3.0.13-1~deb12u1",
						PackageURL: "pkg:deb/debian/bookworm/libssl3@3.0.13-1~deb12u1",
					},
					ImpactPaths: [][]formats.ComponentRow{{
						{Name: "platform.jfrog.io/swamp-docker/swamp", Version: "latest"},
						{Name: "sha256__f21c087a3964a446bce1aa4e3ec7cf82020dd77ad14f1cf4ea49cbb32eda1595.tar", Version: "", PreferredLocation: &formats.Location{File: "sha256__f21c087a3964a446bce1aa4e3ec7cf82020dd77ad14f1cf4ea49cbb32eda1595.tar"}},
						{Name: "debian:bookworm:libssl3", Version: "3.0.13-1~deb12u1", PreferredLocation: &formats.Location{File: "libssl3:3.0.13-1~deb12u1"}},
					}},
					DirectComponents: []formats.ComponentRow{
						{Name: "sha256__f21c087a3964a446bce1aa4e3ec7cf82020dd77ad14f1cf4ea49cbb32eda1595.tar", Version: "", PreferredLocation: &formats.Location{File: "sha256__f21c087a3964a446bce1aa4e3ec7cf82020dd77ad14f1cf4ea49cbb32eda1595.tar"}},
					},
				},
				ContextualAnalysis: &formats.Applicability{
					Status:             jasutils.Applicable.String(),
					ScannerDescription: "The Scanner checks for CVE-2024-6119",
					Evidence: []formats.Evidence{
						{Location: formats.Location{File: "file://usr/local/bin/node", StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 1}, Reason: "ca msg"},
					},
				},
				CveVulnerability: cyclonedx.Vulnerability{
					BOMRef:      "CVE-2024-6119",
					ID:          "XRAY-632747",
					Description: "Issue summary",
					Ratings: &[]cyclonedx.VulnerabilityRating{
						{Source: &cyclonedx.Source{Name: "Xray"}, Severity: cyclonedx.SeverityUnknown},
					},
				},
				JfrogResearchInformation: &formats.JfrogResearchInformation{SeverityDetails: formats.SeverityDetails{Severity: "Medium"}},
			},
		},
		Secrets: []violationutils.JasViolation{
			{
				Violation: violationutils.Violation{
					Watch:         "watch",
					ViolationType: violationutils.SecretsViolationType,
					Policies:      []violationutils.Policy{{PolicyName: "policy"}},
					ViolationId:   "sec-violation-1",
					Severity:      severityutils.Low,
				},
				Rule:     validations.CreateDummyJasRule("REQ.SECRET.GENERIC.CODE"),
				Result:   validations.CreateDummySecretViolationResult("REQ.SECRET.GENERIC.CODE", jasutils.Inactive, "expired", "watch", "sec-violation-1", []string{"policy"}, formats.Location{File: filepath.Join("temp", "folders", "T", "tmpsfyn_3d1", "unpacked", "sha256", "9e88ea9de1b44baba5e96a79e33e4af64334b2bf129e838e12f6dae71b5c86f0", "usr", "src", "app", "server", "index.js"), StartLine: 5, StartColumn: 7, EndLine: 5, EndColumn: 57, Snippet: "tok************"}),
				Location: validations.CreateDummyLocation(formats.Location{File: filepath.Join("temp", "folders", "T", "tmpsfyn_3d1", "unpacked", "sha256", "9e88ea9de1b44baba5e96a79e33e4af64334b2bf129e838e12f6dae71b5c86f0", "usr", "src", "app", "server", "index.js"), StartLine: 5, StartColumn: 7, EndLine: 5, EndColumn: 57, Snippet: "tok************"}),
			},
		},
	})
	return cmdResults, expected
}

func TestConvertNonCveSecurityViolation(t *testing.T) {
	issueId := "XRAY-642164"
	component := cyclonedx.Component{
		BOMRef:     "pkg:pypi/zlibxjson@8.2",
		PackageURL: "pkg:pypi/zlibxjson@8.2",
		Type:       cyclonedx.ComponentTypeLibrary,
		Name:       "zlibxjson",
		Version:    "8.2",
	}
	cmdResults := results.NewCommandResults(utils.SourceCode)
	cmdResults.ResultContext = results.ResultContext{GitRepoHttpsCloneUrl: "https://github.com/o/r.git"}
	cmdResults.NewScanResults(results.ScanTarget{Target: t.TempDir()}).SetSbom(&cyclonedx.BOM{Components: &[]cyclonedx.Component{component}})
	cmdResults.SetViolations(0, violationutils.Violations{Sca: []violationutils.CveViolation{{
		ScaViolation: violationutils.ScaViolation{
			Violation: violationutils.Violation{
				ViolationId:   "2134635593116241920",
				ViolationType: violationutils.CveViolationType,
				Severity:      severityutils.Critical,
				Watch:         "malicious-watch",
				Policies:      []violationutils.Policy{{PolicyName: "malicious-policy", Rule: "malicious"}},
			},
			ImpactedComponent: &component,
			DirectComponents:  []formats.ComponentRow{{Name: "zlibxjson", Version: "8.2"}},
		},
		CveVulnerability: cyclonedx.Vulnerability{ID: issueId, BOMRef: issueId, Description: "Malicious package zlibxjson for Python"},
	}}})
	params := ResultConvertParams{HasViolationContext: true, IncludeVulnerabilities: false, SimplifiedOutput: true}

	simpleJson, err := NewCommandResultsConvertor(params).ConvertToSimpleJson(cmdResults)
	assert.NoError(t, err)
	if assert.Len(t, simpleJson.SecurityViolations, 1) {
		assert.Equal(t, issueId, simpleJson.SecurityViolations[0].IssueId)
		assert.Empty(t, simpleJson.SecurityViolations[0].Cves)
		assert.Equal(t, "zlibxjson", simpleJson.SecurityViolations[0].ImpactedDependencyName)
	}

	sarifReport, err := NewCommandResultsConvertor(params).ConvertToSarif(cmdResults)
	assert.NoError(t, err)
	var ruleIds []string
	for _, run := range sarifReport.Runs {
		if run.Tool.Driver.Name == nil || *run.Tool.Driver.Name != sarifparser.PolicyEnforcerToolName {
			continue
		}
		for _, result := range run.Results {
			if result.RuleID != nil {
				ruleIds = append(ruleIds, *result.RuleID)
			}
		}
	}
	assert.Equal(t, []string{issueId + "_zlibxjson_8.2"}, ruleIds)

	summary, err := NewCommandResultsConvertor(params).ConvertToSummary(cmdResults)
	assert.NoError(t, err)
	if assert.Len(t, summary.Scans, 1) && assert.NotNil(t, summary.Scans[0].Violations) {
		assert.Equal(t, 1, summary.Scans[0].Violations.GetTotal())
	}
}
