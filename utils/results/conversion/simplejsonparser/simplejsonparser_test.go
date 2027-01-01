package simplejsonparser

import (
	"path/filepath"
	"testing"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/owenrumney/go-sarif/v3/pkg/report/v210/sarif"
	"github.com/stretchr/testify/assert"

	"github.com/jfrog/jfrog-cli-security/utils/formats"
	"github.com/jfrog/jfrog-cli-security/utils/formats/sarifutils"
	"github.com/jfrog/jfrog-cli-security/utils/jasutils"
	"github.com/jfrog/jfrog-cli-security/utils/results"
	"github.com/jfrog/jfrog-cli-security/utils/severityutils"
	"github.com/jfrog/jfrog-cli-security/utils/techutils"
	"github.com/jfrog/jfrog-client-go/xray/services"
)

var (
	testScaScanVulnerabilities = []services.Vulnerability{
		{
			IssueId:  "XRAY-1",
			Summary:  "summary-1",
			Severity: "High",
			Cves:     []services.Cve{{Id: "CVE-1", CvssV3Score: "5.3", CvssV3Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", Cwe: []string{"cwe-1"}}},
			Components: map[string]services.Component{
				"component-A": {
					ImpactPaths: [][]services.ImpactPathNode{{
						{ComponentId: "root"},
						{ComponentId: "component-A"},
					}},
				},
				"component-B": {
					ImpactPaths: [][]services.ImpactPathNode{{
						{ComponentId: "root"},
						{ComponentId: "component-B"},
					}},
				},
			},
		},
		{
			IssueId:  "XRAY-2",
			Summary:  "summary-2",
			Severity: "Low",
			Cves:     []services.Cve{{Id: "CVE-2", CvssV2Score: "5.0", CvssV2Vector: "CVSS:2.0/AV:N/AC:L/Au:N/C:N/I:N/A:P", Cwe: []string{"CWE-284", "NVD-CWE-noinfo"}}},
			Components: map[string]services.Component{
				"component-B": {
					ImpactPaths: [][]services.ImpactPathNode{{
						{ComponentId: "root"},
						{ComponentId: "component-B"},
					}},
				},
			},
		},
	}
)

func TestSortVulnerabilityOrViolationRows(t *testing.T) {
	testCases := []struct {
		name          string
		rows          []formats.VulnerabilityOrViolationRow
		expectedOrder []string
	}{
		{
			name: "Sort by severity with different severity values",
			rows: []formats.VulnerabilityOrViolationRow{
				{
					Summary: "Summary 1",
					ImpactedDependencyDetails: formats.ImpactedDependencyDetails{
						SeverityDetails:           severityutils.GetAsDetails(severityutils.High, jasutils.Applicable, false),
						ImpactedDependencyName:    "Dependency 1",
						ImpactedDependencyVersion: "1.0.0",
					},
					FixedVersions: []string{},
				},
				{
					Summary: "Summary 2",
					ImpactedDependencyDetails: formats.ImpactedDependencyDetails{
						SeverityDetails:           severityutils.GetAsDetails(severityutils.Critical, jasutils.Applicable, false),
						ImpactedDependencyName:    "Dependency 2",
						ImpactedDependencyVersion: "2.0.0",
					},
					FixedVersions: []string{"1.0.0"},
				},
				{
					ImpactedDependencyDetails: formats.ImpactedDependencyDetails{
						SeverityDetails:           severityutils.GetAsDetails(severityutils.Medium, jasutils.NotApplicable, false),
						ImpactedDependencyName:    "Dependency 3",
						ImpactedDependencyVersion: "3.0.0",
					},
					Summary:       "Summary 3",
					FixedVersions: []string{},
				},
			},
			expectedOrder: []string{"Dependency 2", "Dependency 1", "Dependency 3"},
		},
		{
			name: "Sort by severity with same severity values, but different fixed versions",
			rows: []formats.VulnerabilityOrViolationRow{
				{
					ImpactedDependencyDetails: formats.ImpactedDependencyDetails{
						SeverityDetails:           severityutils.GetAsDetails(severityutils.Critical, jasutils.Applicable, false),
						ImpactedDependencyName:    "Dependency 1",
						ImpactedDependencyVersion: "1.0.0",
					},
					Summary:       "Summary 1",
					FixedVersions: []string{"1.0.0"},
				},
				{
					ImpactedDependencyDetails: formats.ImpactedDependencyDetails{
						SeverityDetails:           severityutils.GetAsDetails(severityutils.Critical, jasutils.Applicable, false),
						ImpactedDependencyName:    "Dependency 2",
						ImpactedDependencyVersion: "2.0.0",
					},
					Summary:       "Summary 2",
					FixedVersions: []string{},
				},
			},
			expectedOrder: []string{"Dependency 1", "Dependency 2"},
		},
		{
			name: "Sort by severity with same severity values different applicability",
			rows: []formats.VulnerabilityOrViolationRow{
				{
					ImpactedDependencyDetails: formats.ImpactedDependencyDetails{
						SeverityDetails:           severityutils.GetAsDetails(severityutils.Critical, jasutils.Applicable, false),
						ImpactedDependencyName:    "Dependency 1",
						ImpactedDependencyVersion: "1.0.0",
					},
					Summary:       "Summary 1",
					Applicable:    jasutils.Applicable.String(),
					FixedVersions: []string{"1.0.0"},
				},
				{
					Summary:    "Summary 2",
					Applicable: jasutils.NotApplicable.String(),
					ImpactedDependencyDetails: formats.ImpactedDependencyDetails{
						SeverityDetails:           severityutils.GetAsDetails(severityutils.Critical, jasutils.NotApplicable, false),
						ImpactedDependencyName:    "Dependency 2",
						ImpactedDependencyVersion: "2.0.0",
					},
				},
				{
					Summary:    "Summary 3",
					Applicable: jasutils.ApplicabilityUndetermined.String(),
					ImpactedDependencyDetails: formats.ImpactedDependencyDetails{
						SeverityDetails:           severityutils.GetAsDetails(severityutils.Critical, jasutils.ApplicabilityUndetermined, false),
						ImpactedDependencyName:    "Dependency 3",
						ImpactedDependencyVersion: "2.0.0",
					},
				},
			},
			expectedOrder: []string{"Dependency 1", "Dependency 3", "Dependency 2"},
		},
		{
			name: "Sort by severity with multiple severity values and different applicability",
			rows: []formats.VulnerabilityOrViolationRow{
				{
					ImpactedDependencyDetails: formats.ImpactedDependencyDetails{
						SeverityDetails:           severityutils.GetAsDetails(severityutils.Low, jasutils.Applicable, false),
						ImpactedDependencyName:    "Dependency 1",
						ImpactedDependencyVersion: "1.0.0",
					},
				},
				{
					ImpactedDependencyDetails: formats.ImpactedDependencyDetails{
						SeverityDetails:           severityutils.GetAsDetails(severityutils.High, jasutils.NotApplicable, false),
						ImpactedDependencyName:    "Dependency 2",
						ImpactedDependencyVersion: "2.0.0",
					},
				},
				{
					Applicable: jasutils.ApplicabilityUndetermined.String(),
					ImpactedDependencyDetails: formats.ImpactedDependencyDetails{
						SeverityDetails:           severityutils.GetAsDetails(severityutils.Information, jasutils.NotCovered, false),
						ImpactedDependencyName:    "Dependency 3",
						ImpactedDependencyVersion: "2.0.0",
					},
				},
				{
					ImpactedDependencyDetails: formats.ImpactedDependencyDetails{
						SeverityDetails:           severityutils.GetAsDetails(severityutils.Low, jasutils.NotCovered, false),
						ImpactedDependencyName:    "Dependency 4",
						ImpactedDependencyVersion: "2.0.0",
					},
				},
				{
					ImpactedDependencyDetails: formats.ImpactedDependencyDetails{
						SeverityDetails:           severityutils.GetAsDetails(severityutils.Unknown, jasutils.ApplicabilityUndetermined, false),
						ImpactedDependencyName:    "Dependency 5",
						ImpactedDependencyVersion: "2.0.0",
					},
				},
				{
					ImpactedDependencyDetails: formats.ImpactedDependencyDetails{
						SeverityDetails:           severityutils.GetAsDetails(severityutils.Critical, jasutils.Applicable, false),
						ImpactedDependencyName:    "Dependency 6",
						ImpactedDependencyVersion: "2.0.0",
					},
				},
			},
			expectedOrder: []string{"Dependency 6", "Dependency 1", "Dependency 4", "Dependency 3", "Dependency 5", "Dependency 2"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sortVulnerabilityOrViolationRows(tc.rows)
			for i, row := range tc.rows {
				assert.Equal(t, tc.expectedOrder[i], row.ImpactedDependencyName)
			}
		})
	}
}

func TestPrepareSimpleJsonVulnerabilities(t *testing.T) {
	testCases := []struct {
		name              string
		input             []services.Vulnerability
		target            results.ScanTarget
		entitledForJas    bool
		applicabilityRuns []*sarif.Run
		expectedOutput    []formats.VulnerabilityOrViolationRow
	}{
		{
			name:   "No vulnerabilities",
			target: results.ScanTarget{Target: "target"},
		},
		{
			name:   "Vulnerabilities not entitled for JAS",
			input:  testScaScanVulnerabilities,
			target: results.ScanTarget{Target: "target"},
			expectedOutput: []formats.VulnerabilityOrViolationRow{
				{
					Summary: "summary-1",
					IssueId: "XRAY-1",
					Cves:    []formats.CveRow{{Id: "CVE-1", CvssV3: "5.3", CvssV3Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", Cwe: []string{"cwe-1"}}},
					ImpactedDependencyDetails: formats.ImpactedDependencyDetails{
						SeverityDetails:        formats.SeverityDetails{Severity: "High", SeverityNumValue: 27},
						ImpactedDependencyName: "component-A",
						// Direct
						Components: []formats.ComponentRow{{
							Id:                "component-A",
							Name:              "component-A",
							PreferredLocation: &formats.Location{File: "descriptor.json"},
						}},
					},
					ImpactPaths: [][]formats.ComponentRow{{{Id: "root", Name: "root"}, {Id: "component-A", Name: "component-A"}}},
				},
				{
					Summary: "summary-1",
					IssueId: "XRAY-1",
					Cves:    []formats.CveRow{{Id: "CVE-1", CvssV3: "5.3", CvssV3Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", Cwe: []string{"cwe-1"}}},
					ImpactedDependencyDetails: formats.ImpactedDependencyDetails{
						SeverityDetails:        formats.SeverityDetails{Severity: "High", SeverityNumValue: 27},
						ImpactedDependencyName: "component-B",
						// Direct
						Components: []formats.ComponentRow{{
							Id:                "component-B",
							Name:              "component-B",
							PreferredLocation: &formats.Location{File: "descriptor.json"},
						}},
					},
					ImpactPaths: [][]formats.ComponentRow{{{Id: "root", Name: "root"}, {Id: "component-B", Name: "component-B"}}},
				},
				{
					Summary: "summary-2",
					IssueId: "XRAY-2",
					Cves:    []formats.CveRow{{Id: "CVE-2", CvssV2: "5.0", CvssV2Vector: "CVSS:2.0/AV:N/AC:L/Au:N/C:N/I:N/A:P", Cwe: []string{"CWE-284", "NVD-CWE-noinfo"}}},
					ImpactedDependencyDetails: formats.ImpactedDependencyDetails{
						SeverityDetails:        formats.SeverityDetails{Severity: "Low", SeverityNumValue: 17},
						ImpactedDependencyName: "component-B",
						// Direct
						Components: []formats.ComponentRow{{
							Id:                "component-B",
							Name:              "component-B",
							PreferredLocation: &formats.Location{File: "descriptor.json"},
						}},
					},
					ImpactPaths: [][]formats.ComponentRow{{{Id: "root", Name: "root"}, {Id: "component-B", Name: "component-B"}}},
				},
			},
		},
		{
			name:           "Vulnerabilities with Jas",
			input:          testScaScanVulnerabilities,
			target:         results.ScanTarget{Target: "target"},
			entitledForJas: true,
			applicabilityRuns: []*sarif.Run{
				sarifutils.CreateRunWithDummyResultAndRuleProperties(
					sarifutils.CreateDummyPassingResult("applic_CVE-1"),
					[]string{"applicability"}, []string{"not_applicable"},
				).WithInvocations([]*sarif.Invocation{sarif.NewInvocation().WithWorkingDirectory(sarif.NewSimpleArtifactLocation("target"))}),
				sarifutils.CreateRunWithDummyResultAndRuleProperties(
					sarifutils.CreateResultWithLocations("applic_CVE-2", "applic_CVE-2", "note", sarifutils.CreateLocation("target/file", 0, 0, 0, 0, "snippet")),
					[]string{"applicability"}, []string{"applicable"},
				).WithInvocations([]*sarif.Invocation{sarif.NewInvocation().WithWorkingDirectory(sarif.NewSimpleArtifactLocation("target"))}),
			},
			expectedOutput: []formats.VulnerabilityOrViolationRow{
				{
					Summary:    "summary-1",
					IssueId:    "XRAY-1",
					Applicable: jasutils.NotApplicable.String(),
					Cves: []formats.CveRow{{
						Id:            "CVE-1",
						CvssV3:        "5.3",
						CvssV3Vector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
						Cwe:           []string{"cwe-1"},
						Applicability: &formats.Applicability{ScannerDescription: "rule-msg", Status: jasutils.NotApplicable.String()}},
					},
					ImpactedDependencyDetails: formats.ImpactedDependencyDetails{
						SeverityDetails:        formats.SeverityDetails{Severity: "High", SeverityNumValue: 5},
						ImpactedDependencyName: "component-A",
						// Direct
						Components: []formats.ComponentRow{{
							Id:                "component-A",
							Name:              "component-A",
							PreferredLocation: &formats.Location{File: "descriptor.json"},
						}},
					},
					ImpactPaths: [][]formats.ComponentRow{{{Id: "root", Name: "root"}, {Id: "component-A", Name: "component-A"}}},
				},
				{
					Summary:    "summary-1",
					IssueId:    "XRAY-1",
					Applicable: jasutils.NotApplicable.String(),
					Cves: []formats.CveRow{{
						Id:            "CVE-1",
						CvssV3:        "5.3",
						CvssV3Vector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
						Cwe:           []string{"cwe-1"},
						Applicability: &formats.Applicability{ScannerDescription: "rule-msg", Status: jasutils.NotApplicable.String()}},
					},
					ImpactedDependencyDetails: formats.ImpactedDependencyDetails{
						SeverityDetails:        formats.SeverityDetails{Severity: "High", SeverityNumValue: 5},
						ImpactedDependencyName: "component-B",
						// Direct
						Components: []formats.ComponentRow{{
							Id:                "component-B",
							Name:              "component-B",
							PreferredLocation: &formats.Location{File: "descriptor.json"},
						}},
					},
					ImpactPaths: [][]formats.ComponentRow{{{Id: "root", Name: "root"}, {Id: "component-B", Name: "component-B"}}},
				},
				{
					Summary:    "summary-2",
					IssueId:    "XRAY-2",
					Applicable: jasutils.Applicable.String(),
					Cves: []formats.CveRow{{
						Id:           "CVE-2",
						CvssV2:       "5.0",
						CvssV2Vector: "CVSS:2.0/AV:N/AC:L/Au:N/C:N/I:N/A:P",
						Cwe:          []string{"CWE-284", "NVD-CWE-noinfo"},
						Applicability: &formats.Applicability{
							ScannerDescription: "rule-msg",
							Status:             jasutils.Applicable.String(),
							Evidence: []formats.Evidence{{
								Location: formats.Location{File: "file", StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 1, Snippet: "snippet"},
								Reason:   "applic_CVE-2",
							}},
						},
					}},
					ImpactedDependencyDetails: formats.ImpactedDependencyDetails{
						SeverityDetails:        formats.SeverityDetails{Severity: "Low", SeverityNumValue: 21},
						ImpactedDependencyName: "component-B",
						// Direct
						Components: []formats.ComponentRow{{
							Id:                "component-B",
							Name:              "component-B",
							PreferredLocation: &formats.Location{File: "descriptor.json"},
						}},
					},
					ImpactPaths: [][]formats.ComponentRow{{{Id: "root", Name: "root"}, {Id: "component-B", Name: "component-B"}}},
				},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := PrepareSimpleJsonVulnerabilities(tc.target, []string{filepath.Join(tc.target.Target, "descriptor.json")}, services.ScanResponse{Vulnerabilities: tc.input}, false, tc.entitledForJas, tc.applicabilityRuns...)
			assert.NoError(t, err)
			assert.ElementsMatch(t, tc.expectedOutput, out)
		})
	}
}

func TestPrepareSimpleJsonLicenses(t *testing.T) {
	testCases := []struct {
		name           string
		target         results.ScanTarget
		licenses       []services.License
		expectedOutput []formats.LicenseRow
	}{
		{
			name:   "No licenses",
			target: results.ScanTarget{Target: "target"},
		},
		{
			name:   "Licenses",
			target: results.ScanTarget{Target: "target"},
			licenses: []services.License{
				{
					Key:  "license-1",
					Name: "license-1-name",
					Components: map[string]services.Component{
						"component-B": {
							ImpactPaths: [][]services.ImpactPathNode{{
								{ComponentId: "root"},
								{ComponentId: "component-B"},
							}},
						},
					},
				},
			},
			expectedOutput: []formats.LicenseRow{
				{
					LicenseKey: "license-1",
					ImpactedDependencyDetails: formats.ImpactedDependencyDetails{
						ImpactedDependencyName: "component-B",
						// Direct
						Components: []formats.ComponentRow{{
							Id:                "component-B",
							Name:              "component-B",
							PreferredLocation: &formats.Location{File: "target"},
						}},
					},
					ImpactPaths: [][]formats.ComponentRow{{{Id: "root", Name: "root"}, {Id: "component-B", Name: "component-B"}}},
				},
			},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := PrepareSimpleJsonLicenses(tc.target, tc.licenses, false)
			assert.NoError(t, err)
			assert.ElementsMatch(t, tc.expectedOutput, out)
		})
	}
}

func TestPrepareSimpleJsonJasIssues(t *testing.T) {
	issues := []*sarif.Run{
		// Secrets detection
		sarifutils.CreateRunWithDummyResultsInWd("target",
			sarifutils.CreateResultWithOneLocation(filepath.Join("target", "file"), 1, 2, 3, 4, "secret-snippet", "secret-rule-id", "note"),
		),
	}
	testCases := []struct {
		name           string
		target         results.ScanTarget
		entitledForJas bool
		jasIssues      []*sarif.Run
		expectedOutput []formats.SourceCodeRow
	}{
		{
			name:           "No JAS issues",
			entitledForJas: true,
			target:         results.ScanTarget{Target: filepath.Join("root", "target")},
		},
		{
			name:           "JAS issues - not entitled",
			target:         results.ScanTarget{Target: "target"},
			jasIssues:      issues,
			expectedOutput: []formats.SourceCodeRow{},
		},
		{
			name:           "JAS issues",
			entitledForJas: true,
			target:         results.ScanTarget{Target: "target"},
			jasIssues:      issues,
			expectedOutput: []formats.SourceCodeRow{
				{
					Finding:         "result-msg",
					Location:        formats.Location{File: "file", StartLine: 1, StartColumn: 2, EndLine: 3, EndColumn: 4, Snippet: "secret-snippet"},
					SeverityDetails: formats.SeverityDetails{Severity: "Low", SeverityNumValue: 21},
					ScannerInfo:     formats.ScannerInfo{RuleId: "secret-rule-id", ScannerDescription: "rule-msg"},
				},
			},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := PrepareSimpleJsonJasIssues(tc.entitledForJas, false, tc.jasIssues...)
			assert.NoError(t, err)
			assert.ElementsMatch(t, tc.expectedOutput, out)
		})
	}
}

func TestPrepareSimpleJsonVulnerabilities_Technology(t *testing.T) {
	testCases := []struct {
		name                 string
		target               results.ScanTarget
		vulns                []services.Vulnerability
		expectedTechPerIssue map[string]techutils.Technology
	}{
		{
			name:   "Target technology used as fallback",
			target: results.ScanTarget{Target: "target", Technologies: []techutils.Technology{techutils.Npm}},
			vulns: []services.Vulnerability{
				{
					IssueId:  "XRAY-100",
					Summary:  "vuln without tech",
					Severity: "High",
					Components: map[string]services.Component{
						"npm://dep:1.0.0": {
							ImpactPaths: [][]services.ImpactPathNode{{{ComponentId: "root"}, {ComponentId: "npm://dep:1.0.0"}}},
						},
					},
				},
			},
			expectedTechPerIssue: map[string]techutils.Technology{
				"XRAY-100": techutils.Npm,
			},
		},
		{
			name:   "Response technology takes precedence over empty target",
			target: results.ScanTarget{Target: "target"},
			vulns: []services.Vulnerability{
				{
					IssueId:    "XRAY-200",
					Summary:    "vuln with response tech",
					Severity:   "Medium",
					Technology: "pip",
					Components: map[string]services.Component{
						"pip://dep:2.0.0": {
							ImpactPaths: [][]services.ImpactPathNode{{{ComponentId: "root"}, {ComponentId: "pip://dep:2.0.0"}}},
						},
					},
				},
			},
			expectedTechPerIssue: map[string]techutils.Technology{
				"XRAY-200": techutils.Pip,
			},
		},
		{
			name:   "Target technology wins when response is generic",
			target: results.ScanTarget{Target: "target", Technologies: []techutils.Technology{techutils.Maven}},
			vulns: []services.Vulnerability{
				{
					IssueId:    "XRAY-300",
					Summary:    "generic vuln",
					Severity:   "Low",
					Technology: "generic",
					Components: map[string]services.Component{
						"maven://dep:3.0.0": {
							ImpactPaths: [][]services.ImpactPathNode{{{ComponentId: "root"}, {ComponentId: "maven://dep:3.0.0"}}},
						},
					},
				},
			},
			expectedTechPerIssue: map[string]techutils.Technology{
				"XRAY-300": techutils.Maven,
			},
		},
		{
			name:   "Target with multiple technologies and issues",
			target: results.ScanTarget{Target: "target", Technologies: []techutils.Technology{techutils.Maven, techutils.Npm}},
			vulns: []services.Vulnerability{
				{
					IssueId:    "XRAY-400",
					Summary:    "vuln with npm tech",
					Severity:   "Medium",
					Technology: "npm",
					Components: map[string]services.Component{
						"npm://dep:4.0.0": {
							ImpactPaths: [][]services.ImpactPathNode{{{ComponentId: "root"}, {ComponentId: "npm://dep:4.0.0"}}},
						},
					},
				},
				{
					IssueId:    "XRAY-500",
					Summary:    "vuln with maven tech",
					Severity:   "Low",
					Technology: "maven",
					Components: map[string]services.Component{
						"maven://dep:5.0.0": {
							ImpactPaths: [][]services.ImpactPathNode{{{ComponentId: "root"}, {ComponentId: "maven://dep:5.0.0"}}},
						},
					},
				},
			},
			expectedTechPerIssue: map[string]techutils.Technology{
				"XRAY-400": techutils.Npm,
				"XRAY-500": techutils.Maven,
			},
		},
		{
			name:   "Poetry target with pypi response",
			target: results.ScanTarget{Target: "target", Technologies: []techutils.Technology{techutils.Poetry}},
			vulns: []services.Vulnerability{
				{
					IssueId:    "XRAY-600",
					Summary:    "pypi vuln",
					Severity:   "High",
					Technology: "pypi",
					Components: map[string]services.Component{
						"pypi://dep:6.0.0": {
							ImpactPaths: [][]services.ImpactPathNode{{{ComponentId: "root"}, {ComponentId: "pypi://dep:6.0.0"}}},
						},
					},
				},
			},
			expectedTechPerIssue: map[string]techutils.Technology{
				"XRAY-600": techutils.Poetry,
			},
		},
		{
			name:   "Gradle target with gav response",
			target: results.ScanTarget{Target: "target", Technologies: []techutils.Technology{techutils.Gradle}},
			vulns: []services.Vulnerability{
				{
					IssueId:    "XRAY-800",
					Summary:    "gav vuln",
					Severity:   "Low",
					Technology: "gav",
					Components: map[string]services.Component{
						"gav://dep:8.0.0": {
							ImpactPaths: [][]services.ImpactPathNode{{{ComponentId: "root"}, {ComponentId: "gav://dep:8.0.0"}}},
						},
					},
				},
			},
			expectedTechPerIssue: map[string]techutils.Technology{
				"XRAY-800": techutils.Gradle,
			},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := PrepareSimpleJsonVulnerabilities(tc.target, nil, services.ScanResponse{Vulnerabilities: tc.vulns}, false, false)
			assert.NoError(t, err)
			for _, row := range rows {
				expectedTech, ok := tc.expectedTechPerIssue[row.IssueId]
				if assert.True(t, ok, "unexpected issue %s in output", row.IssueId) {
					assert.Equal(t, expectedTech, row.Technology, "IssueId %s: Technology mismatch", row.IssueId)
				}
			}
		})
	}
}

func TestToReferences(t *testing.T) {
	tests := []struct {
		name     string
		vuln     cyclonedx.Vulnerability
		expected []string
	}{
		{name: "none", vuln: cyclonedx.Vulnerability{}, expected: []string{}},
		{
			name: "advisories first, then references",
			vuln: cyclonedx.Vulnerability{
				Advisories: &[]cyclonedx.Advisory{{URL: "https://example.com/a"}, {URL: ""}},
				References: &[]cyclonedx.VulnerabilityReference{{ID: "GHSA-1", Source: &cyclonedx.Source{URL: "https://example.com/b"}}},
			},
			expected: []string{"https://example.com/a", "https://example.com/b"},
		},
		{
			name: "overlapping urls are listed once",
			vuln: cyclonedx.Vulnerability{
				Advisories: &[]cyclonedx.Advisory{{URL: "https://example.com/a"}},
				References: &[]cyclonedx.VulnerabilityReference{{ID: "GHSA-1", Source: &cyclonedx.Source{URL: "https://example.com/a"}}},
			},
			expected: []string{"https://example.com/a"},
		},
		{
			name: "legacy reference without id",
			vuln: cyclonedx.Vulnerability{
				References: &[]cyclonedx.VulnerabilityReference{{Source: &cyclonedx.Source{URL: "https://example.com/legacy"}}},
			},
			expected: []string{"https://example.com/legacy"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, toReferences(tt.vuln))
		})
	}
}

func TestParseSbomLicensesKeepsCustomKeys(t *testing.T) {
	sbom := cyclonedx.NewBOM()
	sbom.Components = &[]cyclonedx.Component{{
		BOMRef:     "pkg:maven/org.example/lib@1.0",
		PackageURL: "pkg:maven/org.example/lib@1.0",
		Type:       cyclonedx.ComponentTypeLibrary,
		Licenses: &cyclonedx.Licenses{
			{License: &cyclonedx.License{ID: "MIT"}},
			{License: &cyclonedx.License{Name: "LicenseRef-jfrog-x11-dec1"}},
			{License: &cyclonedx.License{ID: "LicenseRef-legacy"}},
			{License: &cyclonedx.License{Name: "Some free text"}},
		},
	}}
	converter := NewCmdResultsSimpleJsonConverter(false, false)
	assert.NoError(t, converter.Reset(results.ResultsMetaData{}, results.ResultsStatus{}, false))
	assert.NoError(t, converter.ParseNewTargetResults(results.ScanTarget{Target: "target"}))
	assert.NoError(t, converter.ParseSbomLicenses(sbom))
	output, err := converter.Get()
	assert.NoError(t, err)
	got := map[string]string{}
	for _, row := range output.Licenses {
		got[row.LicenseName] = row.LicenseKey
	}
	assert.Equal(t, map[string]string{
		"MIT":                       "MIT",
		"LicenseRef-jfrog-x11-dec1": "LicenseRef-jfrog-x11-dec1",
		"LicenseRef-legacy":         "LicenseRef-legacy",
		"Some free text":            "",
	}, got)
}
