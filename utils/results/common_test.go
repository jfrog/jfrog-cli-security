package results

import (
	"fmt"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/owenrumney/go-sarif/v3/pkg/report/v210/sarif"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-cli-security/utils/formats"
	"github.com/jfrog/jfrog-cli-security/utils/formats/cdxutils"
	"github.com/jfrog/jfrog-cli-security/utils/formats/sarifutils"
	"github.com/jfrog/jfrog-cli-security/utils/jasutils"
	"github.com/jfrog/jfrog-cli-security/utils/severityutils"
	"github.com/jfrog/jfrog-cli-security/utils/techutils"

	"github.com/jfrog/jfrog-client-go/xray/services"
	xrayUtils "github.com/jfrog/jfrog-client-go/xray/services/utils"
)

func TestFindMaxCVEScore(t *testing.T) {
	testCases := []struct {
		name           string
		severity       severityutils.Severity
		status         jasutils.ApplicabilityStatus
		cves           []formats.CveRow
		expectedOutput string
		expectedError  bool
	}{
		{
			name:           "CVEScore with valid float values",
			severity:       severityutils.High,
			status:         jasutils.Applicable,
			cves:           []formats.CveRow{{Id: "CVE-2021-1234", CvssV3: "7.5"}, {Id: "CVE-2021-5678", CvssV3: "9.2"}},
			expectedOutput: "9.2",
		},
		{
			name:           "CVEScore with invalid float value",
			severity:       severityutils.High,
			status:         jasutils.Applicable,
			cves:           []formats.CveRow{{Id: "CVE-2022-4321", CvssV3: "invalid"}},
			expectedOutput: "",
			expectedError:  true,
		},
		{
			name:           "CVEScore without values",
			severity:       severityutils.High,
			status:         jasutils.Applicable,
			cves:           []formats.CveRow{},
			expectedOutput: "8.9",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			output, err := FindMaxCVEScore(tc.severity, tc.status, tc.cves)
			assert.False(t, tc.expectedError && err == nil)
			assert.Equal(t, tc.expectedOutput, output)
		})
	}
}

func TestGetIssueIdentifier(t *testing.T) {
	testCases := []struct {
		name           string
		cves           []formats.CveRow
		delimiter      string
		issueId        string
		expectedOutput string
	}{
		{
			name:           "Single CVE",
			cves:           []formats.CveRow{{Id: "CVE-2022-1234"}},
			delimiter:      ",",
			issueId:        "XRAY-123456",
			expectedOutput: "CVE-2022-1234",
		},
		{
			name:           "Multiple CVEs",
			cves:           []formats.CveRow{{Id: "CVE-2022-1234"}, {Id: "CVE-2019-1234"}},
			delimiter:      ", ",
			issueId:        "XRAY-123456",
			expectedOutput: "CVE-2022-1234, CVE-2019-1234",
		},
		{
			name:           "No CVEs",
			cves:           nil,
			delimiter:      ", ",
			issueId:        "XRAY-123456",
			expectedOutput: "XRAY-123456",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			output := GetIssueIdentifier(tc.cves, tc.issueId, tc.delimiter)
			assert.Equal(t, tc.expectedOutput, output)
		})
	}
}

func TestIsImpactPathIsSubset(t *testing.T) {
	testCases := []struct {
		name                           string
		target, source, expectedResult []services.ImpactPathNode
	}{
		{"subset found in both target and source",
			[]services.ImpactPathNode{{ComponentId: "B"}, {ComponentId: "C"}},
			[]services.ImpactPathNode{{ComponentId: "A"}, {ComponentId: "B"}, {ComponentId: "C"}},
			[]services.ImpactPathNode{{ComponentId: "B"}, {ComponentId: "C"}},
		},
		{"subset not found in both target and source",
			[]services.ImpactPathNode{{ComponentId: "A"}, {ComponentId: "B"}, {ComponentId: "D"}},
			[]services.ImpactPathNode{{ComponentId: "A"}, {ComponentId: "B"}, {ComponentId: "C"}},
			[]services.ImpactPathNode{},
		},
		{"target and source are identical",
			[]services.ImpactPathNode{{ComponentId: "A"}, {ComponentId: "B"}},
			[]services.ImpactPathNode{{ComponentId: "A"}, {ComponentId: "B"}},
			[]services.ImpactPathNode{{ComponentId: "A"}, {ComponentId: "B"}},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := isImpactPathIsSubset(tc.target, tc.source)
			assert.Equal(t, tc.expectedResult, result)
		})
	}
}

func TestAppendUniqueImpactPathsForMultipleRoots(t *testing.T) {
	testCases := []struct {
		name           string
		target         [][]services.ImpactPathNode
		source         [][]services.ImpactPathNode
		expectedResult [][]services.ImpactPathNode
	}{
		{
			name: "subset is found in both target and source",
			target: [][]services.ImpactPathNode{
				{{ComponentId: "A"}, {ComponentId: "B"}, {ComponentId: "C"}},
				{{ComponentId: "D"}, {ComponentId: "E"}},
			},
			source: [][]services.ImpactPathNode{
				{{ComponentId: "B"}, {ComponentId: "C"}},
				{{ComponentId: "F"}, {ComponentId: "G"}},
			},
			expectedResult: [][]services.ImpactPathNode{
				{{ComponentId: "B"}, {ComponentId: "C"}},
				{{ComponentId: "D"}, {ComponentId: "E"}},
				{{ComponentId: "F"}, {ComponentId: "G"}},
			},
		},
		{
			name: "subset is not found in both target and source",
			target: [][]services.ImpactPathNode{
				{{ComponentId: "A"}, {ComponentId: "B"}, {ComponentId: "C"}},
				{{ComponentId: "D"}, {ComponentId: "E"}},
			},
			source: [][]services.ImpactPathNode{
				{{ComponentId: "B"}, {ComponentId: "C"}},
				{{ComponentId: "F"}, {ComponentId: "G"}},
			},
			expectedResult: [][]services.ImpactPathNode{
				{{ComponentId: "B"}, {ComponentId: "C"}},
				{{ComponentId: "D"}, {ComponentId: "E"}},
				{{ComponentId: "F"}, {ComponentId: "G"}},
			},
		},
		{
			name:   "target slice is empty",
			target: [][]services.ImpactPathNode{},
			source: [][]services.ImpactPathNode{
				{{ComponentId: "E"}},
				{{ComponentId: "F"}, {ComponentId: "G"}},
			},
			expectedResult: [][]services.ImpactPathNode{
				{{ComponentId: "E"}},
				{{ComponentId: "F"}, {ComponentId: "G"}},
			},
		},
		{
			name: "source slice is empty",
			target: [][]services.ImpactPathNode{
				{{ComponentId: "A"}, {ComponentId: "B"}},
				{{ComponentId: "C"}, {ComponentId: "D"}},
			},
			source: [][]services.ImpactPathNode{},
			expectedResult: [][]services.ImpactPathNode{
				{{ComponentId: "A"}, {ComponentId: "B"}},
				{{ComponentId: "C"}, {ComponentId: "D"}},
			},
		},
		{
			name: "target and source slices are identical",
			target: [][]services.ImpactPathNode{
				{{ComponentId: "A"}, {ComponentId: "B"}},
				{{ComponentId: "C"}, {ComponentId: "D"}},
			},
			source: [][]services.ImpactPathNode{
				{{ComponentId: "A"}, {ComponentId: "B"}},
				{{ComponentId: "C"}, {ComponentId: "D"}},
			},
			expectedResult: [][]services.ImpactPathNode{
				{{ComponentId: "A"}, {ComponentId: "B"}},
				{{ComponentId: "C"}, {ComponentId: "D"}},
			},
		},
		{
			name: "target and source slices contain multiple subsets",
			target: [][]services.ImpactPathNode{
				{{ComponentId: "A"}, {ComponentId: "B"}},
				{{ComponentId: "C"}, {ComponentId: "D"}},
			},
			source: [][]services.ImpactPathNode{
				{{ComponentId: "A"}, {ComponentId: "B"}, {ComponentId: "E"}},
				{{ComponentId: "C"}, {ComponentId: "D"}, {ComponentId: "F"}},
				{{ComponentId: "G"}, {ComponentId: "H"}},
			},
			expectedResult: [][]services.ImpactPathNode{
				{{ComponentId: "A"}, {ComponentId: "B"}},
				{{ComponentId: "C"}, {ComponentId: "D"}},
				{{ComponentId: "G"}, {ComponentId: "H"}},
			},
		},
	}

	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expectedResult, AppendUniqueImpactPathsForMultipleRoots(test.target, test.source))
		})
	}
}

func TestGetImpactPathKey(t *testing.T) {
	testCases := []struct {
		path        []services.ImpactPathNode
		expectedKey string
	}{
		{
			path: []services.ImpactPathNode{
				{ComponentId: "A"},
				{ComponentId: "B"},
			},
			expectedKey: "B",
		},
		{
			path: []services.ImpactPathNode{
				{ComponentId: "A"},
			},
			expectedKey: "A",
		},
	}

	for _, test := range testCases {
		key := getImpactPathKey(test.path)
		assert.Equal(t, test.expectedKey, key)
	}
}

func TestAppendUniqueImpactPaths(t *testing.T) {
	testCases := []struct {
		name          string
		multipleRoots bool
		target        [][]services.ImpactPathNode
		source        [][]services.ImpactPathNode
		expected      [][]services.ImpactPathNode
	}{
		{
			name:          "Test case 1: Unique impact paths found",
			multipleRoots: false,
			target: [][]services.ImpactPathNode{
				{{ComponentId: "A"}},
				{{ComponentId: "B"}},
			},
			source: [][]services.ImpactPathNode{
				{{ComponentId: "C"}},
				{{ComponentId: "D"}},
			},
			expected: [][]services.ImpactPathNode{
				{{ComponentId: "A"}},
				{{ComponentId: "B"}},
				{{ComponentId: "C"}},
				{{ComponentId: "D"}},
			},
		},
		{
			name:          "Test case 2: No unique impact paths found",
			multipleRoots: false,
			target: [][]services.ImpactPathNode{
				{{ComponentId: "A"}},
				{{ComponentId: "B"}},
			},
			source: [][]services.ImpactPathNode{
				{{ComponentId: "A"}},
				{{ComponentId: "B"}},
			},
			expected: [][]services.ImpactPathNode{
				{{ComponentId: "A"}},
				{{ComponentId: "B"}},
			},
		},
		{
			name:          "Test case 3: paths in source are not in target",
			multipleRoots: false,
			target: [][]services.ImpactPathNode{
				{{ComponentId: "A"}, {ComponentId: "B"}},
				{{ComponentId: "C"}, {ComponentId: "D"}},
			},
			source: [][]services.ImpactPathNode{
				{{ComponentId: "E"}},
				{{ComponentId: "F"}, {ComponentId: "G"}},
			},
			expected: [][]services.ImpactPathNode{
				{{ComponentId: "A"}, {ComponentId: "B"}},
				{{ComponentId: "C"}, {ComponentId: "D"}},
				{{ComponentId: "E"}},
				{{ComponentId: "F"}, {ComponentId: "G"}},
			},
		},
		{
			name:          "Test case 4: paths in source are already in target",
			multipleRoots: false,
			target: [][]services.ImpactPathNode{
				{{ComponentId: "A"}, {ComponentId: "B"}},
				{{ComponentId: "C"}, {ComponentId: "D"}},
			},
			source: [][]services.ImpactPathNode{
				{{ComponentId: "A"}, {ComponentId: "B"}},
				{{ComponentId: "C"}, {ComponentId: "D"}},
			},
			expected: [][]services.ImpactPathNode{
				{{ComponentId: "A"}, {ComponentId: "B"}},
				{{ComponentId: "C"}, {ComponentId: "D"}},
			},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := AppendUniqueImpactPaths(tc.target, tc.source, tc.multipleRoots)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestGetCveApplicabilityFieldAndFilterDisqualify(t *testing.T) {
	testCases := []struct {
		name                     string
		entitledForJas           bool
		applicabilityScanResults []*sarif.Run
		cves                     []services.Cve
		components               map[string]services.Component
		expectedResult           jasutils.ApplicabilityStatus
		expectedCves             []formats.CveRow
	}{
		{
			name:           "not entitled for jas",
			entitledForJas: false,
			expectedResult: jasutils.NotScanned,
		},
		{
			name:           "no cves",
			entitledForJas: true,
			applicabilityScanResults: []*sarif.Run{
				sarifutils.CreateRunWithDummyResults(
					sarifutils.CreateResultWithOneLocation("fileName1", 0, 1, 0, 0, "snippet1", "applic_testCve1", "info"),
					sarifutils.CreateDummyPassingResult("applic_testCve2"),
				),
			},
			cves:           nil,
			expectedResult: jasutils.NotCovered,
			expectedCves:   nil,
		},
		{
			name:           "applicable cve",
			entitledForJas: true,
			applicabilityScanResults: []*sarif.Run{
				sarifutils.CreateRunWithDummyResults(sarifutils.CreateDummyPassingResult("applic_testCve1")),
				sarifutils.CreateRunWithDummyResultAndRuleInformation(
					sarifutils.CreateResultWithOneLocation("fileName2", 1, 0, 0, 0, "snippet2", "applic_testCve2", "warning"),
					"rule-msg", "rule-markdown", []string{"applicability"}, []string{"applicable"},
				),
			},
			cves:           []services.Cve{{Id: "testCve2"}},
			expectedResult: jasutils.Applicable,
			expectedCves: []formats.CveRow{{Id: "testCve2", Applicability: &formats.Applicability{Status: string(jasutils.Applicable), Evidence: []formats.Evidence{{
				Reason: "result-msg",
				Location: formats.Location{
					File:        "fileName2",
					StartLine:   1,
					StartColumn: 1,
					EndLine:     1,
					EndColumn:   1,
					Snippet:     "snippet2",
				},
			}}}}},
		},
		{
			name:           "missing context cve",
			entitledForJas: true,
			applicabilityScanResults: []*sarif.Run{
				sarifutils.CreateRunWithDummyResultAndRuleProperties(sarifutils.CreateDummyPassingResult("applic_testCve1"), []string{"applicability"}, []string{"missing_context"}),
			},
			cves:           []services.Cve{{Id: "testCve1"}},
			expectedResult: jasutils.MissingContext,
			expectedCves:   []formats.CveRow{{Id: "testCve1", Applicability: &formats.Applicability{Status: jasutils.MissingContext.String()}}},
		},
		{
			name:           "not covered cve",
			entitledForJas: true,
			applicabilityScanResults: []*sarif.Run{
				sarifutils.CreateRunWithDummyResults(
					sarifutils.CreateDummyPassingResult("applic_testCve1"),
					sarifutils.CreateResultWithOneLocation("fileName3", 0, 1, 0, 0, "snippet3", "applic_testCve2", "info"),
				),
			},
			cves:           []services.Cve{{Id: "testCve3"}},
			expectedResult: jasutils.NotCovered,
			expectedCves:   []formats.CveRow{{Id: "testCve3"}},
		},
		{
			name:           "applicable and not applicable cves",
			entitledForJas: true,
			applicabilityScanResults: []*sarif.Run{
				sarifutils.CreateRunWithDummyResultAndRuleInformation(
					sarifutils.CreateResultWithOneLocation("fileName1", 1, 0, 0, 0, "snippet1", "applic_testCve1", "warning"), "rule-msg", "rule-markdown", []string{"applicability"}, []string{"applicable"},
				),
				sarifutils.CreateRunWithDummyResultAndRuleInformation(
					sarifutils.CreateResultWithOneLocation("fileName2", 2, 0, 0, 0, "snippet2", "applic_testCve2", "warning"), "rule-msg", "rule-markdown", []string{"applicability"}, []string{"not_applicable"},
				),
				sarifutils.CreateRunWithDummyResults(
					sarifutils.CreateDummyPassingResult("applic_testCve3"),
				),
			},
			cves:           []services.Cve{{Id: "testCve1"}, {Id: "testCve2"}},
			expectedResult: jasutils.Applicable,
			expectedCves: []formats.CveRow{
				{Id: "testCve1", Applicability: &formats.Applicability{Status: jasutils.Applicable.String(),
					Evidence: []formats.Evidence{{Reason: "result-msg", Location: formats.Location{File: "fileName1", StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 1, Snippet: "snippet1"}}},
				}},
				{Id: "testCve2", Applicability: &formats.Applicability{Status: jasutils.NotApplicable.String(),
					Evidence: []formats.Evidence{{Reason: "result-msg", Location: formats.Location{File: "fileName2", StartLine: 2, StartColumn: 1, EndLine: 1, EndColumn: 1, Snippet: "snippet2"}}},
				}},
			},
		},
		{
			name:           "applicable wins all statuses",
			entitledForJas: true,
			applicabilityScanResults: []*sarif.Run{
				sarifutils.CreateRunWithDummyResultAndRuleProperties(sarifutils.CreateDummyPassingResult("applic_testCve1"), []string{"applicability"}, []string{"applicable"}),
				sarifutils.CreateRunWithDummyResultAndRuleProperties(sarifutils.CreateDummyPassingResult("applic_testCve2"), []string{"applicability"}, []string{"not_applicable"}),
				sarifutils.CreateRunWithDummyResultAndRuleProperties(sarifutils.CreateDummyPassingResult("applic_testCve3"), []string{"applicability"}, []string{"not_covered"}),
				sarifutils.CreateRunWithDummyResultAndRuleProperties(sarifutils.CreateDummyPassingResult("applic_testCve4"), []string{"applicability"}, []string{"missing_context"}),
			},
			cves:           []services.Cve{{Id: "testCve1"}, {Id: "testCve2"}, {Id: "testCve3"}, {Id: "testCve4"}},
			expectedResult: jasutils.Applicable,
			expectedCves: []formats.CveRow{
				{Id: "testCve1", Applicability: &formats.Applicability{Status: jasutils.Applicable.String()}},
				{Id: "testCve2", Applicability: &formats.Applicability{Status: jasutils.NotApplicable.String()}},
				{Id: "testCve2", Applicability: &formats.Applicability{Status: jasutils.NotCovered.String()}},
				{Id: "testCve2", Applicability: &formats.Applicability{Status: jasutils.MissingContext.String()}},
			},
		},
		{
			name:           "not covered wins not applicable",
			entitledForJas: true,
			applicabilityScanResults: []*sarif.Run{
				sarifutils.CreateRunWithDummyResultAndRuleProperties(sarifutils.CreateDummyPassingResult("applic_testCve1"), []string{"applicability"}, []string{"not_covered"}),
				sarifutils.CreateRunWithDummyResultAndRuleProperties(sarifutils.CreateDummyPassingResult("applic_testCve2"), []string{"applicability"}, []string{"not_applicable"}),
			},
			cves:           []services.Cve{{Id: "testCve1"}, {Id: "testCve2"}},
			expectedResult: jasutils.NotCovered,
			expectedCves: []formats.CveRow{
				{Id: "testCve1", Applicability: &formats.Applicability{Status: string(jasutils.NotCovered)}},
				{Id: "testCve2", Applicability: &formats.Applicability{Status: string(jasutils.NotApplicable)}},
			},
		},
		{
			name:           "undetermined wins not covered",
			entitledForJas: true,
			applicabilityScanResults: []*sarif.Run{
				sarifutils.CreateRunWithDummyResultAndRuleProperties(sarifutils.CreateDummyPassingResult("applic_testCve1"), []string{"applicability"}, []string{"not_covered"}),
				sarifutils.CreateRunWithDummyResultAndRuleProperties(sarifutils.CreateDummyPassingResult("applic_testCve2"), []string{"applicability"}, []string{"undetermined"}),
			},
			cves:           []services.Cve{{Id: "testCve1"}, {Id: "testCve2"}},
			expectedResult: jasutils.ApplicabilityUndetermined,
			expectedCves: []formats.CveRow{
				{Id: "testCve1", Applicability: &formats.Applicability{Status: string(jasutils.NotCovered)}},
				{Id: "testCve2", Applicability: &formats.Applicability{Status: string(jasutils.ApplicabilityUndetermined)}},
			},
		},
		{
			name:           "missing context wins not covered",
			entitledForJas: true,
			applicabilityScanResults: []*sarif.Run{
				sarifutils.CreateRunWithDummyResultAndRuleProperties(sarifutils.CreateDummyPassingResult("applic_testCve1"), []string{"applicability"}, []string{"missing_context"}),
				sarifutils.CreateRunWithDummyResultAndRuleProperties(sarifutils.CreateDummyPassingResult("applic_testCve2"), []string{"applicability"}, []string{"not_covered"}),
			},
			cves:           []services.Cve{{Id: "testCve1"}, {Id: "testCve2"}},
			expectedResult: jasutils.MissingContext,
			expectedCves: []formats.CveRow{{Id: "testCve1", Applicability: &formats.Applicability{Status: jasutils.MissingContext.String()}},
				{Id: "testCve2", Applicability: &formats.Applicability{Status: jasutils.NotCovered.String()}},
			},
		},
		{
			name:           "undetermined with undetermined reason",
			entitledForJas: true,
			applicabilityScanResults: []*sarif.Run{
				sarifutils.CreateRunWithDummyResultAndRuleProperties(sarifutils.CreateDummyPassingResult("applic_testCve2"), []string{"applicability", "undetermined_reason"}, []string{"undetermined", "however"}),
			},
			cves:           []services.Cve{{Id: "testCve2"}},
			expectedResult: jasutils.ApplicabilityUndetermined,
			expectedCves: []formats.CveRow{
				{Id: "testCve2", Applicability: &formats.Applicability{Status: jasutils.ApplicabilityUndetermined.String(), UndeterminedReason: "however"}},
			},
		},
		{
			name:           "disqualified evidence",
			entitledForJas: true,
			applicabilityScanResults: []*sarif.Run{
				sarifutils.CreateRunWithDummyResultAndRuleProperties(sarifutils.CreateResultWithOneLocation("fileName4", 1, 0, 0, 0, "snippet", "applic_testCve2", "warning"), []string{"applicability"}, []string{"applicable"}),
				sarifutils.CreateRunWithDummyResultAndRuleProperties(sarifutils.CreateDummyPassingResult("applic_testCve1"), []string{"applicability"}, []string{"not_applicable"}),
			},
			cves: []services.Cve{{Id: "testCve1"}, {Id: "testCve2"}},
			components: map[string]services.Component{
				"npm://protobufjs:6.11.2": {ImpactPaths: [][]services.ImpactPathNode{{services.ImpactPathNode{FullPath: "fileName4", ComponentId: "npm://mquery:3.2.2"}}}},
				"npm://mquery:3.2.2":      {},
			},
			expectedResult: jasutils.Applicable,
			expectedCves: []formats.CveRow{
				{Id: "testCve1", Applicability: &formats.Applicability{Status: string(jasutils.NotApplicable)}},
				{Id: "testCve2", Applicability: &formats.Applicability{Status: string(jasutils.Applicable), Evidence: []formats.Evidence{{Reason: "result-msg", Location: formats.Location{File: "fileName4", StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 1, Snippet: "snippet"}}}}},
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			cves := convertCves(testCase.cves)
			for i := range cves {
				cves[i].Applicability = GetCveApplicabilityFieldAndFilterDisqualify(cves[i].Id, testCase.applicabilityScanResults, testCase.components)
			}
			applicableValue := GetApplicableCveStatus(testCase.entitledForJas, testCase.applicabilityScanResults, cves)
			assert.Equal(t, testCase.expectedResult, applicableValue)
			if assert.True(t, len(testCase.expectedCves) == len(cves)) {
				for i := range cves {
					if testCase.expectedCves[i].Applicability != nil && assert.NotNil(t, cves[i].Applicability) {
						assert.Equal(t, testCase.expectedCves[i].Applicability.Status, cves[i].Applicability.Status)
						assert.ElementsMatch(t, testCase.expectedCves[i].Applicability.Evidence, cves[i].Applicability.Evidence)
					}
				}
			}
		})
	}
}

func TestShouldDisqualifyEvidence(t *testing.T) {
	testCases := []struct {
		name       string
		component  map[string]services.Component
		filePath   string
		disqualify bool
	}{
		{
			name:       "package folders",
			component:  map[string]services.Component{"npm://protobufjs:6.11.2": {}},
			filePath:   "file:///Users/jfrog/test/node_modules/protobufjs/src/badCode.js",
			disqualify: true,
		}, {
			name:       "nested folders",
			component:  map[string]services.Component{"npm://protobufjs:6.11.2": {}},
			filePath:   "file:///Users/jfrog/test/node_modules/someDep/node_modules/protobufjs/src/badCode.js",
			disqualify: true,
		}, {
			name:       "applicability in node modules",
			component:  map[string]services.Component{"npm://protobufjs:6.11.2": {}},
			filePath:   "file:///Users/jfrog/test/node_modules/mquery/src/badCode.js",
			disqualify: false,
		}, {
			// Only npm supported
			name:       "not npm",
			component:  map[string]services.Component{"yarn://protobufjs:6.11.2": {}},
			filePath:   "file:///Users/jfrog/test/node_modules/protobufjs/src/badCode.js",
			disqualify: false,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.disqualify, shouldDisqualifyEvidence(tc.component, tc.filePath))
		})
	}
}

func TestGetDirectComponents(t *testing.T) {
	tests := []struct {
		name                        string
		target                      string
		impactPaths                 [][]services.ImpactPathNode
		expectedDirectComponentRows []formats.ComponentRow
		expectedConvImpactPaths     [][]formats.ComponentRow
	}{
		{
			name:                        "one direct component",
			impactPaths:                 [][]services.ImpactPathNode{{services.ImpactPathNode{ComponentId: "gav://jfrog:pack:1.2.3"}}},
			expectedDirectComponentRows: []formats.ComponentRow{{Id: "gav://jfrog:pack:1.2.3", Name: "jfrog:pack", Version: "1.2.3"}},
			expectedConvImpactPaths:     [][]formats.ComponentRow{{{Id: "gav://jfrog:pack:1.2.3", Name: "jfrog:pack", Version: "1.2.3"}}},
		},
		{
			name:                        "one direct component with target",
			target:                      filepath.Join("root", "dir", "file"),
			impactPaths:                 [][]services.ImpactPathNode{{services.ImpactPathNode{ComponentId: "gav://jfrog:pack1:1.2.3"}, services.ImpactPathNode{ComponentId: "gav://jfrog:pack2:1.2.3"}}},
			expectedDirectComponentRows: []formats.ComponentRow{{Id: "gav://jfrog:pack2:1.2.3", Name: "jfrog:pack2", Version: "1.2.3", PreferredLocation: &formats.Location{File: filepath.Join("root", "dir", "file")}}},
			expectedConvImpactPaths:     [][]formats.ComponentRow{{{Id: "gav://jfrog:pack1:1.2.3", Name: "jfrog:pack1", Version: "1.2.3"}, {Id: "gav://jfrog:pack2:1.2.3", Name: "jfrog:pack2", Version: "1.2.3"}}},
		},
		{
			name:        "multiple direct components",
			target:      filepath.Join("root", "dir", "file"),
			impactPaths: [][]services.ImpactPathNode{{services.ImpactPathNode{ComponentId: "gav://jfrog:pack1:1.2.3"}, services.ImpactPathNode{ComponentId: "gav://jfrog:pack21:1.2.3"}, services.ImpactPathNode{ComponentId: "gav://jfrog:pack3:1.2.3"}}, {services.ImpactPathNode{ComponentId: "gav://jfrog:pack1:1.2.3"}, services.ImpactPathNode{ComponentId: "gav://jfrog:pack22:1.2.3"}, services.ImpactPathNode{ComponentId: "gav://jfrog:pack3:1.2.3"}}},
			expectedDirectComponentRows: []formats.ComponentRow{
				{Id: "gav://jfrog:pack21:1.2.3", Name: "jfrog:pack21", Version: "1.2.3", PreferredLocation: &formats.Location{File: filepath.Join("root", "dir", "file")}},
				{Id: "gav://jfrog:pack22:1.2.3", Name: "jfrog:pack22", Version: "1.2.3", PreferredLocation: &formats.Location{File: filepath.Join("root", "dir", "file")}},
			},
			expectedConvImpactPaths: [][]formats.ComponentRow{{{Id: "gav://jfrog:pack1:1.2.3", Name: "jfrog:pack1", Version: "1.2.3"}, {Id: "gav://jfrog:pack21:1.2.3", Name: "jfrog:pack21", Version: "1.2.3"}, {Id: "gav://jfrog:pack3:1.2.3", Name: "jfrog:pack3", Version: "1.2.3"}}, {{Id: "gav://jfrog:pack1:1.2.3", Name: "jfrog:pack1", Version: "1.2.3"}, {Id: "gav://jfrog:pack22:1.2.3", Name: "jfrog:pack22", Version: "1.2.3"}, {Id: "gav://jfrog:pack3:1.2.3", Name: "jfrog:pack3", Version: "1.2.3"}}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actualComponentRows, actualConvImpactPaths := getDirectComponentsAndImpactPaths(test.target, test.impactPaths)
			assert.ElementsMatch(t, test.expectedDirectComponentRows, actualComponentRows)
			assert.ElementsMatch(t, test.expectedConvImpactPaths, actualConvImpactPaths)
		})
	}
}

func TestExtractComponentDirectComponentsInBOM(t *testing.T) {
	tests := []struct {
		name            string
		bom             *cyclonedx.BOM
		component       cyclonedx.Component
		impactPaths     [][]formats.ComponentRow
		expectedDirects []formats.ComponentRow
	}{
		{
			name: "Component is root dependency - returns component itself",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root Component", Version: "1.0.0"},
					{BOMRef: "comp1", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 1", Version: "1.0.0"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"comp1"}},
				},
			},
			component:   cyclonedx.Component{BOMRef: "root", Name: "Root Component", Version: "1.0.0"},
			impactPaths: [][]formats.ComponentRow{{{Id: "root", Name: "Root Component", Version: "1.0.0"}}},
			expectedDirects: []formats.ComponentRow{
				{Id: "root", Name: "Root Component", Version: "1.0.0"},
			},
		},
		{
			name: "Component is direct dependency - returns component itself",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root Component", Version: "1.0.0"},
					{BOMRef: "direct1", Type: cyclonedx.ComponentTypeLibrary, Name: "Direct 1", Version: "2.0.0"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"direct1"}},
				},
			},
			component:   cyclonedx.Component{BOMRef: "direct1", Name: "Direct 1", Version: "2.0.0"},
			impactPaths: [][]formats.ComponentRow{{{Id: "root", Name: "Root Component", Version: "1.0.0"}, {Id: "direct1", Name: "Direct 1", Version: "2.0.0"}}},
			expectedDirects: []formats.ComponentRow{
				{Id: "direct1", Name: "Direct 1", Version: "2.0.0"},
			},
		},
		{
			name: "Component is transitive - returns first direct from impact path",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root Component", Version: "1.0.0"},
					{BOMRef: "direct1", Type: cyclonedx.ComponentTypeLibrary, Name: "Direct 1", Version: "2.0.0"},
					{BOMRef: "transitive1", Type: cyclonedx.ComponentTypeLibrary, Name: "Transitive 1", Version: "3.0.0"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"direct1"}},
					{Ref: "direct1", Dependencies: &[]string{"transitive1"}},
				},
			},
			component: cyclonedx.Component{BOMRef: "transitive1", Name: "Transitive 1", Version: "3.0.0"},
			impactPaths: [][]formats.ComponentRow{{
				{Id: "root", Name: "Root Component", Version: "1.0.0"},
				{Id: "direct1", Name: "Direct 1", Version: "2.0.0"},
				{Id: "transitive1", Name: "Transitive 1", Version: "3.0.0"},
			}},
			expectedDirects: []formats.ComponentRow{
				{Id: "direct1", Name: "Direct 1", Version: "2.0.0"},
			},
		},
		{
			name: "Deep transitive - returns first direct in path",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root1", Type: cyclonedx.ComponentTypeLibrary, Name: "Root 1", Version: "1.0.0", Properties: &[]cyclonedx.Property{{Name: "jfrog:dependency:type", Value: "root"}}},
					{BOMRef: "root2", Type: cyclonedx.ComponentTypeLibrary, Name: "Root 2", Version: "1.0.0", Properties: &[]cyclonedx.Property{{Name: "jfrog:dependency:type", Value: "root"}}},
					{BOMRef: "direct1", Type: cyclonedx.ComponentTypeLibrary, Name: "Direct 1", Version: "2.0.0"},
					{BOMRef: "trans1", Type: cyclonedx.ComponentTypeLibrary, Name: "Transitive 1", Version: "3.0.0"},
					{BOMRef: "trans2", Type: cyclonedx.ComponentTypeLibrary, Name: "Transitive 2", Version: "4.0.0"},
					{BOMRef: "deepTrans", Type: cyclonedx.ComponentTypeLibrary, Name: "Deep Transitive", Version: "5.0.0"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root1", Dependencies: &[]string{"root2"}},
					{Ref: "root2", Dependencies: &[]string{"direct1"}},
					{Ref: "direct1", Dependencies: &[]string{"trans1"}},
					{Ref: "trans1", Dependencies: &[]string{"trans2"}},
					{Ref: "trans2", Dependencies: &[]string{"deepTrans"}},
				},
			},
			component: cyclonedx.Component{BOMRef: "deepTrans", Name: "Deep Transitive", Version: "5.0.0"},
			impactPaths: [][]formats.ComponentRow{{
				{Id: "root1", Name: "Root 1", Version: "1.0.0"},
				{Id: "root2", Name: "Root 2", Version: "1.0.0"},
				{Id: "direct1", Name: "Direct 1", Version: "2.0.0"},
				{Id: "trans1", Name: "Transitive 1", Version: "3.0.0"},
				{Id: "trans2", Name: "Transitive 2", Version: "4.0.0"},
				{Id: "deepTrans", Name: "Deep Transitive", Version: "5.0.0"},
			}},
			expectedDirects: []formats.ComponentRow{
				{Id: "direct1", Name: "Direct 1", Version: "2.0.0"},
			},
		},
		{
			name: "Component is transitive with multiple impact paths - returns first direct from each path",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root Component", Version: "1.0.0"},
					{BOMRef: "directA", Type: cyclonedx.ComponentTypeLibrary, Name: "Direct A", Version: "2.0.0"},
					{BOMRef: "directB", Type: cyclonedx.ComponentTypeLibrary, Name: "Direct B", Version: "2.1.0"},
					{BOMRef: "directC", Type: cyclonedx.ComponentTypeLibrary, Name: "Direct C", Version: "2.2.0"},
					{BOMRef: "transitive1", Type: cyclonedx.ComponentTypeLibrary, Name: "Transitive 1", Version: "3.0.0"},
					{BOMRef: "transitive2", Type: cyclonedx.ComponentTypeLibrary, Name: "Transitive 2", Version: "3.1.0"},
					{BOMRef: "transitive3", Type: cyclonedx.ComponentTypeLibrary, Name: "Transitive 3", Version: "3.2.0"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"directA", "directB", "directC"}},
					{Ref: "directA", Dependencies: &[]string{"transitive1", "transitive3"}},
					{Ref: "directB", Dependencies: &[]string{"transitive1"}},
					{Ref: "directC", Dependencies: &[]string{"transitive2"}},
				},
			},
			component: cyclonedx.Component{BOMRef: "transitive1", Name: "Transitive 1", Version: "3.0.0"},
			impactPaths: [][]formats.ComponentRow{
				{
					{Id: "root", Name: "Root Component", Version: "1.0.0"},
					{Id: "directA", Name: "Direct A", Version: "2.0.0"},
					{Id: "transitive1", Name: "Transitive 1", Version: "3.0.0"},
				},
				{
					{Id: "root", Name: "Root Component", Version: "1.0.0"},
					{Id: "directB", Name: "Direct B", Version: "2.1.0"},
					{Id: "transitive1", Name: "Transitive 1", Version: "3.0.0"},
				},
			},
			expectedDirects: []formats.ComponentRow{
				{Id: "directA", Name: "Direct A", Version: "2.0.0"},
				{Id: "directB", Name: "Direct B", Version: "2.1.0"},
			},
		},
		{
			name: "Component with evidence location - location preserved in result",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root Component", Version: "1.0.0"},
					{
						BOMRef:  "direct1",
						Type:    cyclonedx.ComponentTypeLibrary,
						Name:    "Direct 1",
						Version: "2.0.0",
						Evidence: &cyclonedx.Evidence{
							Occurrences: &[]cyclonedx.EvidenceOccurrence{{Location: "package.json"}},
						},
					},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"direct1"}},
				},
			},
			component: cyclonedx.Component{
				BOMRef:  "direct1",
				Name:    "Direct 1",
				Version: "2.0.0",
				Evidence: &cyclonedx.Evidence{
					Occurrences: &[]cyclonedx.EvidenceOccurrence{{Location: "package.json"}},
				},
			},
			impactPaths: [][]formats.ComponentRow{{{Id: "root", Name: "Root Component", Version: "1.0.0"}, {Id: "direct1", Name: "Direct 1", Version: "2.0.0"}}},
			expectedDirects: []formats.ComponentRow{
				{Id: "direct1", Name: "Direct 1", Version: "2.0.0", Evidences: []formats.Location{{File: "package.json"}}},
			},
		},
		{
			name: "Component not in impact paths - return empty",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root Component", Version: "1.0.0"},
					{BOMRef: "direct1", Type: cyclonedx.ComponentTypeLibrary, Name: "Direct 1", Version: "2.0.0"},
					{BOMRef: "transitive1", Type: cyclonedx.ComponentTypeLibrary, Name: "Transitive 1", Version: "3.0.0"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"direct1"}},
					{Ref: "direct1", Dependencies: &[]string{"transitive1"}},
				},
			},
			component:       cyclonedx.Component{BOMRef: "transitive1", Name: "Transitive 1", Version: "3.0.0"},
			impactPaths:     [][]formats.ComponentRow{},
			expectedDirects: nil,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actualDirects := ExtractComponentDirectComponentsInBOM(cdxutils.NewBOMIndex(test.bom, true), test.component, test.impactPaths)
			assert.ElementsMatch(t, test.expectedDirects, actualDirects)
		})
	}
}

func TestGetFinalApplicabilityStatus(t *testing.T) {
	testCases := []struct {
		name           string
		input          []jasutils.ApplicabilityStatus
		hasRuns        bool
		expectedOutput jasutils.ApplicabilityStatus
	}{
		{
			name:           "applicable wins all statuses",
			hasRuns:        true,
			input:          []jasutils.ApplicabilityStatus{jasutils.ApplicabilityUndetermined, jasutils.NotScanned, jasutils.Applicable, jasutils.NotCovered, jasutils.NotApplicable},
			expectedOutput: jasutils.Applicable,
		},
		{
			name:           "undetermined wins not covered",
			input:          []jasutils.ApplicabilityStatus{jasutils.NotCovered, jasutils.ApplicabilityUndetermined, jasutils.NotCovered, jasutils.NotApplicable},
			expectedOutput: jasutils.ApplicabilityUndetermined,
		},
		{
			name:           "missing context wins not covered",
			input:          []jasutils.ApplicabilityStatus{jasutils.NotCovered, jasutils.MissingContext, jasutils.NotCovered, jasutils.NotApplicable},
			expectedOutput: jasutils.MissingContext,
		},
		{
			name:           "not covered wins not applicable",
			input:          []jasutils.ApplicabilityStatus{jasutils.NotApplicable, jasutils.NotCovered, jasutils.NotApplicable},
			expectedOutput: jasutils.NotCovered,
		},
		{
			name:           "all statuses are not applicable",
			input:          []jasutils.ApplicabilityStatus{jasutils.NotApplicable, jasutils.NotApplicable, jasutils.NotApplicable},
			expectedOutput: jasutils.NotApplicable,
		},
		{
			name:           "no statuses - no runs",
			input:          []jasutils.ApplicabilityStatus{},
			expectedOutput: jasutils.NotScanned,
		},
		{
			name:           "no statuses - has runs",
			input:          []jasutils.ApplicabilityStatus{},
			hasRuns:        true,
			expectedOutput: jasutils.NotCovered,
		},
		{
			name:           "ignore not scanned statuses",
			input:          []jasutils.ApplicabilityStatus{jasutils.NotScanned, jasutils.NotScanned},
			hasRuns:        true,
			expectedOutput: jasutils.NotCovered,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expectedOutput, GetFinalApplicabilityStatus(tc.hasRuns, tc.input))
		})
	}
}

func TestExtractXrayDirectViolations(t *testing.T) {
	var xrayResponseForDirectViolationsTest = []services.ScanResponse{
		{
			Violations: []services.Violation{
				{IssueId: "issueId_2", Technology: techutils.Pipenv.String(),
					Cves:       []services.Cve{{Id: "testCve4"}, {Id: "testCve5"}},
					Components: map[string]services.Component{"issueId_2_direct_dependency": {}}},
			},
		},
	}
	tests := []struct {
		directDependencies []string
		directCvesCount    int
		indirectCvesCount  int
	}{
		{directDependencies: []string{"issueId_2_direct_dependency", "issueId_1_direct_dependency"},
			directCvesCount:   2,
			indirectCvesCount: 0,
		},
		// Vulnerability dependency, should be ignored by function
		{directDependencies: []string{"issueId_1_direct_dependency"},
			directCvesCount:   0,
			indirectCvesCount: 2,
		},
		{directDependencies: []string{},
			directCvesCount:   0,
			indirectCvesCount: 2,
		},
	}

	for _, test := range tests {
		directCves, indirectCves := ExtractCvesFromScanResponse(xrayResponseForDirectViolationsTest, test.directDependencies)
		assert.Len(t, directCves, test.directCvesCount)
		assert.Len(t, indirectCves, test.indirectCvesCount)
	}
}

func TestExtractXrayDirectVulnerabilities(t *testing.T) {
	var xrayResponseForDirectVulnerabilitiesTest = []services.ScanResponse{
		{
			ScanId: "scanId_1",
			Vulnerabilities: []services.Vulnerability{
				{
					IssueId: "issueId_1", Technology: techutils.Pipenv.String(),
					Cves:       []services.Cve{{Id: "testCve1"}, {Id: "testCve2"}, {Id: "testCve3"}},
					Components: map[string]services.Component{"issueId_1_direct_dependency": {}},
				},
				{
					IssueId: "issueId_2", Technology: techutils.Pipenv.String(),
					Cves:       []services.Cve{{Id: "testCve4"}, {Id: "testCve5"}},
					Components: map[string]services.Component{"issueId_2_direct_dependency": {}},
				},
			},
		},
	}
	tests := []struct {
		directDependencies []string
		directCvesCount    int
		indirectCvesCount  int
	}{
		{
			directDependencies: []string{"issueId_1_direct_dependency"},
			directCvesCount:    3,
			indirectCvesCount:  2,
		},
		{
			directDependencies: []string{"issueId_2_direct_dependency"},
			directCvesCount:    2,
			indirectCvesCount:  3,
		},
		{directDependencies: []string{},
			directCvesCount:   0,
			indirectCvesCount: 5,
		},
	}

	for _, test := range tests {
		directCves, indirectCves := ExtractCvesFromScanResponse(xrayResponseForDirectVulnerabilitiesTest, test.directDependencies)
		assert.Len(t, directCves, test.directCvesCount)
		assert.Len(t, indirectCves, test.indirectCvesCount)
	}
}

func TestSearchTargetResultsByRelativePath(t *testing.T) {
	oneTargetCmdResults := NewCommandResults(utils.SourceCode)
	oneTargetCmdResults.NewScanResults(ScanTarget{Target: path.Join("root", "path", "to", "dir")})

	multiTargetCmdResults := NewCommandResults(utils.SourceCode)
	multiTargetCmdResults.NewScanResults(ScanTarget{Target: path.Join("root", "dir")})
	multiTargetCmdResults.NewScanResults(ScanTarget{Target: path.Join("root", "another", "dir")})

	testCases := []struct {
		name          string
		target        string
		cmdResults    *SecurityCommandResults
		expectedFound bool
	}{
		{
			name:          "One target in results - same path",
			target:        path.Join("root", "path", "to", "dir"),
			cmdResults:    oneTargetCmdResults,
			expectedFound: true,
		},
		{
			name:          "One target in results - same relative",
			target:        path.Join("path", "to", "dir"),
			cmdResults:    oneTargetCmdResults,
			expectedFound: false,
		},
		{
			name:          "One target in results - not found",
			target:        path.Join("some", "scan-dir"),
			cmdResults:    oneTargetCmdResults,
			expectedFound: false,
		},
		{
			name:          "Multiple targets in results - same path",
			target:        path.Join("root", "dir"),
			cmdResults:    multiTargetCmdResults,
			expectedFound: true,
		},
		{
			name:          "Multiple targets in results - same relative",
			target:        path.Join("another", "dir"),
			cmdResults:    multiTargetCmdResults,
			expectedFound: true,
		},
		{
			name:          "Multiple targets in results - not found",
			target:        path.Join("a", "scan-dir"),
			cmdResults:    multiTargetCmdResults,
			expectedFound: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			foundTarget := SearchTargetResultsByRelativePath(tc.target, tc.cmdResults)
			assert.Equal(t, tc.expectedFound, foundTarget != nil)
		})
	}
}

func TestSearchTargetResultsByRelativePathTechnologyDisambiguatesSameDirectory(t *testing.T) {
	sharedDir := filepath.Join("root", "app")
	cmdResults := NewCommandResults(utils.SourceCode)
	// Order intentionally Poetry before Npm (simulates nondeterministic map iteration).
	cmdResults.NewScanResults(ScanTarget{Target: sharedDir, Technologies: []techutils.Technology{techutils.Poetry}})
	cmdResults.NewScanResults(ScanTarget{Target: sharedDir, Technologies: []techutils.Technology{techutils.Npm}})

	// Same absolute path for every target ⇒ common parent equals that path ⇒ relative key is "" (see utils.GetRelativePath).
	relativeKey := utils.GetRelativePath(sharedDir, cmdResults.GetCommonParentPath())
	require.Equal(t, "", relativeKey)

	t.Run("picks npm when requested", func(t *testing.T) {
		found := SearchTargetResultsByRelativePath(relativeKey, cmdResults, techutils.Npm)
		require.NotNil(t, found)
		assert.Equal(t, techutils.Npm, found.Technologies[0])
		assert.Equal(t, sharedDir, found.Target)
	})
	t.Run("picks poetry when requested", func(t *testing.T) {
		found := SearchTargetResultsByRelativePath(relativeKey, cmdResults, techutils.Poetry)
		require.NotNil(t, found)
		assert.Equal(t, techutils.Poetry, found.Technologies[0])
	})
	t.Run("reversed slice order still picks npm", func(t *testing.T) {
		reversed := NewCommandResults(utils.SourceCode)
		reversed.NewScanResults(ScanTarget{Target: sharedDir, Technologies: []techutils.Technology{techutils.Npm}})
		reversed.NewScanResults(ScanTarget{Target: sharedDir, Technologies: []techutils.Technology{techutils.Poetry}})
		rel := utils.GetRelativePath(sharedDir, reversed.GetCommonParentPath())
		found := SearchTargetResultsByRelativePath(rel, reversed, techutils.Npm)
		require.NotNil(t, found)
		assert.Equal(t, techutils.Npm, found.Technologies[0])
	})
}

func TestFormalTechOrCdxCompType_MultiTech(t *testing.T) {
	assert.Equal(t, "Poetry", FormalTechOrCdxCompType("pypi", true, techutils.Poetry))
	assert.Equal(t, "Yarn", FormalTechOrCdxCompType("npm", true, techutils.Yarn))
	assert.Equal(t, "pypi", FormalTechOrCdxCompType("pypi", false, techutils.Poetry))
}

func TestGetIssueTechnology(t *testing.T) {
	tests := []struct {
		name     string
		response string
		compType string
		targets  []techutils.Technology
		expected techutils.Technology
	}{
		{"empty response npm target", "", "npm", []techutils.Technology{techutils.Npm}, techutils.Npm},
		{"pip response poetry target", "pip", "pypi", []techutils.Technology{techutils.Poetry}, techutils.Poetry},
		{"npm response disambiguate", "npm", "npm", []techutils.Technology{techutils.Maven, techutils.Npm}, techutils.Npm},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, GetIssueTechnology(tt.response, tt.targets, tt.compType))
		})
	}
}

func TestDepTreeToSbom(t *testing.T) {
	tests := []struct {
		name                 string
		depTrees             []*xrayUtils.GraphNode
		expectedComponents   *[]cyclonedx.Component
		expectedDependencies *[]cyclonedx.Dependency
	}{
		{
			name:     "empty dep trees",
			depTrees: []*xrayUtils.GraphNode{},
		},
		{
			name: "no deps",
			depTrees: []*xrayUtils.GraphNode{
				{
					Id:    "npm://root:1.0.0",
					Nodes: []*xrayUtils.GraphNode{},
				},
			},
			expectedComponents: &[]cyclonedx.Component{
				{
					// Root
					PackageURL: "pkg:npm/root@1.0.0",
					BOMRef:     "pkg:npm/root@1.0.0",
					Name:       "root",
					Version:    "1.0.0",
					Type:       "library",
				},
			},
		},
		{
			name: "one tree with one node",
			depTrees: []*xrayUtils.GraphNode{
				{
					Id:    "npm://root:1.0.0",
					Nodes: []*xrayUtils.GraphNode{{Id: "npm://A:1.0.1"}},
				},
			},
			expectedComponents: &[]cyclonedx.Component{
				{
					// Root
					PackageURL: "pkg:npm/root@1.0.0",
					BOMRef:     "pkg:npm/root@1.0.0",
					Name:       "root",
					Version:    "1.0.0",
					Type:       "library",
				},
				{
					// Direct
					PackageURL: "pkg:npm/A@1.0.1",
					BOMRef:     "pkg:npm/A@1.0.1",
					Name:       "A",
					Version:    "1.0.1",
					Type:       "library",
				},
			},
			expectedDependencies: &[]cyclonedx.Dependency{
				{
					Ref:          "pkg:npm/root@1.0.0",
					Dependencies: &[]string{"pkg:npm/A@1.0.1"},
				},
			},
		},
		{
			name: "one tree with multiple nodes",
			depTrees: []*xrayUtils.GraphNode{
				{
					Id: "npm://root:1.0.0",
					Nodes: []*xrayUtils.GraphNode{
						{
							Id:    "npm://A:1.0.1",
							Nodes: []*xrayUtils.GraphNode{{Id: "npm://B:1.0.0"}, {Id: "npm://C:1.0.1"}},
						},
						{
							Id:    "npm://D:2.0.0",
							Nodes: []*xrayUtils.GraphNode{{Id: "npm://C:1.0.1"}},
						},
						{
							Id: "npm://B:1.0.0",
						},
					},
				},
			},
			expectedComponents: &[]cyclonedx.Component{
				{
					// Root
					PackageURL: "pkg:npm/root@1.0.0",
					BOMRef:     "pkg:npm/root@1.0.0",
					Name:       "root",
					Version:    "1.0.0",
					Type:       "library",
				},
				{
					// Direct
					PackageURL: "pkg:npm/A@1.0.1",
					BOMRef:     "pkg:npm/A@1.0.1",
					Name:       "A",
					Version:    "1.0.1",
					Type:       "library",
				},
				{
					// Direct
					PackageURL: "pkg:npm/B@1.0.0",
					BOMRef:     "pkg:npm/B@1.0.0",
					Name:       "B",
					Version:    "1.0.0",
					Type:       "library",
				},
				{
					// Indirect
					PackageURL: "pkg:npm/C@1.0.1",
					BOMRef:     "pkg:npm/C@1.0.1",
					Name:       "C",
					Version:    "1.0.1",
					Type:       "library",
				},
				{
					// Direct
					PackageURL: "pkg:npm/D@2.0.0",
					BOMRef:     "pkg:npm/D@2.0.0",
					Name:       "D",
					Version:    "2.0.0",
					Type:       "library",
				},
			},
			expectedDependencies: &[]cyclonedx.Dependency{
				{
					Ref:          "pkg:npm/root@1.0.0",
					Dependencies: &[]string{"pkg:npm/A@1.0.1", "pkg:npm/B@1.0.0", "pkg:npm/D@2.0.0"},
				},
				{
					Ref:          "pkg:npm/A@1.0.1",
					Dependencies: &[]string{"pkg:npm/B@1.0.0", "pkg:npm/C@1.0.1"},
				},
				{
					Ref:          "pkg:npm/D@2.0.0",
					Dependencies: &[]string{"pkg:npm/C@1.0.1"},
				},
			},
		},
		{
			name: "multiple trees",
			depTrees: []*xrayUtils.GraphNode{
				{
					Id: "npm://npm-app-root:1.0.0",
					Nodes: []*xrayUtils.GraphNode{
						{
							Id:    "npm://A:1.0.1",
							Nodes: []*xrayUtils.GraphNode{{Id: "npm://B:1.0.0"}},
						},
						{
							Id: "npm://C:1.0.1",
						},
						{
							Id: "npm://D:1.0.0",
						},
					},
				},
				{
					Id: "go://go-app-root:1.0.0",
					Nodes: []*xrayUtils.GraphNode{
						{
							Id:    "go://A:2.0.1",
							Nodes: []*xrayUtils.GraphNode{{Id: "go://B:1.0.0"}, {Id: "go://C:1.0.1"}, {Id: "go://D:1.2.3"}},
						},
					},
				},
			},
			expectedComponents: &[]cyclonedx.Component{
				{
					// Root
					PackageURL: "pkg:npm/npm-app-root@1.0.0",
					BOMRef:     "pkg:npm/npm-app-root@1.0.0",
					Name:       "npm-app-root",
					Version:    "1.0.0",
					Type:       "library",
				},
				{
					// Direct
					PackageURL: "pkg:npm/A@1.0.1",
					BOMRef:     "pkg:npm/A@1.0.1",
					Name:       "A",
					Version:    "1.0.1",
					Type:       "library",
				},
				{
					// Indirect
					PackageURL: "pkg:npm/B@1.0.0",
					BOMRef:     "pkg:npm/B@1.0.0",
					Name:       "B",
					Version:    "1.0.0",
					Type:       "library",
				},
				{
					// Direct
					PackageURL: "pkg:npm/C@1.0.1",
					BOMRef:     "pkg:npm/C@1.0.1",
					Name:       "C",
					Version:    "1.0.1",
					Type:       "library",
				},
				{
					// Direct
					PackageURL: "pkg:npm/D@1.0.0",
					BOMRef:     "pkg:npm/D@1.0.0",
					Name:       "D",
					Version:    "1.0.0",
					Type:       "library",
				},
				{
					// Root
					PackageURL: "pkg:golang/go-app-root@1.0.0",
					BOMRef:     "pkg:golang/go-app-root@1.0.0",
					Name:       "go-app-root",
					Version:    "1.0.0",
					Type:       "library",
				},
				{
					// Direct
					PackageURL: "pkg:golang/A@2.0.1",
					BOMRef:     "pkg:golang/A@2.0.1",
					Name:       "A",
					Version:    "2.0.1",
					Type:       "library",
				},
				{
					// Indirect
					PackageURL: "pkg:golang/B@1.0.0",
					BOMRef:     "pkg:golang/B@1.0.0",
					Name:       "B",
					Version:    "1.0.0",
					Type:       "library",
				},
				{
					// Indirect
					PackageURL: "pkg:golang/C@1.0.1",
					BOMRef:     "pkg:golang/C@1.0.1",
					Name:       "C",
					Version:    "1.0.1",
					Type:       "library",
				},
				{
					// Indirect
					PackageURL: "pkg:golang/D@1.2.3",
					BOMRef:     "pkg:golang/D@1.2.3",
					Name:       "D",
					Version:    "1.2.3",
					Type:       "library",
				},
			},
			expectedDependencies: &[]cyclonedx.Dependency{
				{
					Ref:          "pkg:npm/npm-app-root@1.0.0",
					Dependencies: &[]string{"pkg:npm/A@1.0.1", "pkg:npm/C@1.0.1", "pkg:npm/D@1.0.0"},
				},
				{
					Ref:          "pkg:npm/A@1.0.1",
					Dependencies: &[]string{"pkg:npm/B@1.0.0"},
				},
				{
					Ref:          "pkg:golang/go-app-root@1.0.0",
					Dependencies: &[]string{"pkg:golang/A@2.0.1"},
				},
				{
					Ref:          "pkg:golang/A@2.0.1",
					Dependencies: &[]string{"pkg:golang/B@1.0.0", "pkg:golang/C@1.0.1", "pkg:golang/D@1.2.3"},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			components, dependencies := DepsTreeToSbom(test.depTrees...)
			if dependencies != nil {
				for i := range *dependencies {
					if (*dependencies)[i].Dependencies != nil {
						sort.Strings(*(*dependencies)[i].Dependencies)
					}
				}
			}
			assert.Equal(t, test.expectedComponents, components)
			assert.Equal(t, test.expectedDependencies, dependencies)
		})
	}
}

func TestCompTreeToSbom(t *testing.T) {
	tests := []struct {
		name                 string
		compTrees            []*xrayUtils.BinaryGraphNode
		expectedComponents   *[]cyclonedx.Component
		expectedDependencies *[]cyclonedx.Dependency
	}{
		{
			name:      "empty component trees",
			compTrees: []*xrayUtils.BinaryGraphNode{},
		},
		{
			name: "no deps",
			compTrees: []*xrayUtils.BinaryGraphNode{
				{
					Id:       "gav://jar-app:3.12",
					Path:     "jar-app-3.12.jar",
					Sha1:     "1234567890abcdef1234567890abcdef12345678",
					Sha256:   "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
					Licenses: []string{"Apache-2.0"},
				},
			},
			expectedComponents: &[]cyclonedx.Component{
				{
					PackageURL: "pkg:maven/jar-app@3.12",
					BOMRef:     "pkg:maven/jar-app@3.12",
					Name:       "jar-app",
					Version:    "3.12",
					Type:       "library",
					Evidence: &cyclonedx.Evidence{
						Occurrences: &[]cyclonedx.EvidenceOccurrence{
							{
								Location: "jar-app-3.12.jar",
							},
						},
					},
					Licenses: &cyclonedx.Licenses{
						{
							License: &cyclonedx.License{ID: "Apache-2.0"},
						},
					},
					Hashes: &[]cyclonedx.Hash{
						{
							Algorithm: "SHA-1",
							Value:     "1234567890abcdef1234567890abcdef12345678",
						},
						{
							Algorithm: "SHA-256",
							Value:     "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
						},
					},
				},
			},
		},
		{
			name: "one binary with one dependency",
			compTrees: []*xrayUtils.BinaryGraphNode{
				{
					Id:       "docker://my-docker-image:1.0.0",
					Path:     "my-docker-image-1.0.0.tar",
					Sha1:     "abcdef1234567890abcdef1234567890abcdef12",
					Sha256:   "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
					Licenses: []string{"MIT"},
					Nodes: []*xrayUtils.BinaryGraphNode{
						{
							Id:     "docker://my-dependency:2.0.0",
							Path:   "my-docker-image-1.0.0.tar",
							Sha256: "456abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
						},
					},
				},
			},
			expectedComponents: &[]cyclonedx.Component{
				{
					// Root
					PackageURL: "pkg:docker/my-docker-image@1.0.0",
					BOMRef:     "pkg:docker/my-docker-image@1.0.0",
					Name:       "my-docker-image",
					Version:    "1.0.0",
					Type:       "library",
					Evidence: &cyclonedx.Evidence{
						Occurrences: &[]cyclonedx.EvidenceOccurrence{
							{
								Location: "my-docker-image-1.0.0.tar",
							},
						},
					},
					Licenses: &cyclonedx.Licenses{
						{
							License: &cyclonedx.License{ID: "MIT"},
						},
					},
					Hashes: &[]cyclonedx.Hash{
						{
							Algorithm: "SHA-1",
							Value:     "abcdef1234567890abcdef1234567890abcdef12",
						},
						{
							Algorithm: "SHA-256",
							Value:     "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
						},
					},
				},
				{
					// Dependency
					PackageURL: "pkg:docker/my-dependency@2.0.0",
					BOMRef:     "pkg:docker/my-dependency@2.0.0",
					Name:       "my-dependency",
					Version:    "2.0.0",
					Type:       "library",
					Evidence: &cyclonedx.Evidence{
						Occurrences: &[]cyclonedx.EvidenceOccurrence{
							{
								Location: "my-docker-image-1.0.0.tar",
							},
						},
					},
					Hashes: &[]cyclonedx.Hash{
						{
							Algorithm: "SHA-256",
							Value:     "456abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
						},
					},
				},
			},
			expectedDependencies: &[]cyclonedx.Dependency{
				{
					Ref:          "pkg:docker/my-docker-image@1.0.0",
					Dependencies: &[]string{"pkg:docker/my-dependency@2.0.0"},
				},
			},
		},
		{
			name: "multiple binaries with multiple dependencies",
			compTrees: []*xrayUtils.BinaryGraphNode{
				{
					Id: "docker://my-docker-image:1.0.0",
					Nodes: []*xrayUtils.BinaryGraphNode{
						{
							Id: "docker://my-dependency:2.0.0",
							Nodes: []*xrayUtils.BinaryGraphNode{
								{Id: "docker://my-sub-dependency:3.0.0"},
								{Id: "docker://my-other-dependency:4.0.0"},
							},
						},
					},
				},
				{
					Id:   "gav://my-java-app:1.0.0",
					Path: "my-java-app.jar",
					Nodes: []*xrayUtils.BinaryGraphNode{
						{
							Id: "gav://my-java-dependency:2.0.0",
							Nodes: []*xrayUtils.BinaryGraphNode{
								{Id: "gav://my-java-sub-dependency:3.0.0"},
								{Id: "gav://dependency:4.0.0"},
							},
						},
						{
							Id: "gav://my-java-other-dependency:4.0.0",
							Nodes: []*xrayUtils.BinaryGraphNode{
								{Id: "gav://my-java-sub-dependency:3.0.0"},
							},
						},
						{
							Id: "gav://my-java-sub-dependency:3.0.0",
						},
					},
				},
			},
			expectedComponents: &[]cyclonedx.Component{
				{
					// Docker Root
					PackageURL: "pkg:docker/my-docker-image@1.0.0",
					BOMRef:     "pkg:docker/my-docker-image@1.0.0",
					Name:       "my-docker-image",
					Version:    "1.0.0",
					Type:       "library",
				},
				{
					// Docker Dependency
					PackageURL: "pkg:docker/my-dependency@2.0.0",
					BOMRef:     "pkg:docker/my-dependency@2.0.0",
					Name:       "my-dependency",
					Version:    "2.0.0",
					Type:       "library",
				},
				{
					// Docker Sub-dependency
					PackageURL: "pkg:docker/my-sub-dependency@3.0.0",
					BOMRef:     "pkg:docker/my-sub-dependency@3.0.0",
					Name:       "my-sub-dependency",
					Version:    "3.0.0",
					Type:       "library",
				},
				{
					// Docker Other Dependency
					PackageURL: "pkg:docker/my-other-dependency@4.0.0",
					BOMRef:     "pkg:docker/my-other-dependency@4.0.0",
					Name:       "my-other-dependency",
					Version:    "4.0.0",
					Type:       "library",
				},
				{
					// Jar Root
					PackageURL: "pkg:maven/my-java-app@1.0.0",
					BOMRef:     "pkg:maven/my-java-app@1.0.0",
					Name:       "my-java-app",
					Version:    "1.0.0",
					Type:       "library",
					Evidence: &cyclonedx.Evidence{
						Occurrences: &[]cyclonedx.EvidenceOccurrence{
							{
								Location: "my-java-app.jar",
							},
						},
					},
				},
				{
					// Jar Dependency
					PackageURL: "pkg:maven/my-java-dependency@2.0.0",
					BOMRef:     "pkg:maven/my-java-dependency@2.0.0",
					Name:       "my-java-dependency",
					Version:    "2.0.0",
					Type:       "library",
				},
				{
					// Jar Sub-dependency
					PackageURL: "pkg:maven/my-java-sub-dependency@3.0.0",
					BOMRef:     "pkg:maven/my-java-sub-dependency@3.0.0",
					Name:       "my-java-sub-dependency",
					Version:    "3.0.0",
					Type:       "library",
				},
				{
					// Jar Other Dependency
					PackageURL: "pkg:maven/dependency@4.0.0",
					BOMRef:     "pkg:maven/dependency@4.0.0",
					Name:       "dependency",
					Version:    "4.0.0",
					Type:       "library",
				},
				{
					// Jar Other Java Dependency
					PackageURL: "pkg:maven/my-java-other-dependency@4.0.0",
					BOMRef:     "pkg:maven/my-java-other-dependency@4.0.0",
					Name:       "my-java-other-dependency",
					Version:    "4.0.0",
					Type:       "library",
				},
			},
			expectedDependencies: &[]cyclonedx.Dependency{
				{
					Ref:          "pkg:docker/my-docker-image@1.0.0",
					Dependencies: &[]string{"pkg:docker/my-dependency@2.0.0"},
				},
				{
					Ref:          "pkg:docker/my-dependency@2.0.0",
					Dependencies: &[]string{"pkg:docker/my-other-dependency@4.0.0", "pkg:docker/my-sub-dependency@3.0.0"},
				},
				{
					Ref:          "pkg:maven/my-java-app@1.0.0",
					Dependencies: &[]string{"pkg:maven/my-java-dependency@2.0.0", "pkg:maven/my-java-other-dependency@4.0.0", "pkg:maven/my-java-sub-dependency@3.0.0"},
				},
				{
					Ref:          "pkg:maven/my-java-dependency@2.0.0",
					Dependencies: &[]string{"pkg:maven/dependency@4.0.0", "pkg:maven/my-java-sub-dependency@3.0.0"},
				},
				{
					Ref:          "pkg:maven/my-java-other-dependency@4.0.0",
					Dependencies: &[]string{"pkg:maven/my-java-sub-dependency@3.0.0"},
				},
			},
		},
		{
			name: "duplicate dependencies are deduplicated",
			compTrees: []*xrayUtils.BinaryGraphNode{
				{
					Id: "docker://image:1.0",
					Nodes: []*xrayUtils.BinaryGraphNode{
						{Id: "docker://dep-a:1.0"},
						{Id: "docker://dep-a:1.0"},
						{Id: "docker://dep-b:2.0"},
						{Id: "docker://dep-b:2.0"},
						{Id: "docker://dep-b:2.0"},
					},
				},
			},
			expectedComponents: &[]cyclonedx.Component{
				{
					PackageURL: "pkg:docker/image@1.0",
					BOMRef:     "pkg:docker/image@1.0",
					Name:       "image",
					Version:    "1.0",
					Type:       "library",
				},
				{
					PackageURL: "pkg:docker/dep-a@1.0",
					BOMRef:     "pkg:docker/dep-a@1.0",
					Name:       "dep-a",
					Version:    "1.0",
					Type:       "library",
				},
				{
					PackageURL: "pkg:docker/dep-b@2.0",
					BOMRef:     "pkg:docker/dep-b@2.0",
					Name:       "dep-b",
					Version:    "2.0",
					Type:       "library",
				},
			},
			expectedDependencies: &[]cyclonedx.Dependency{
				{
					Ref:          "pkg:docker/image@1.0",
					Dependencies: &[]string{"pkg:docker/dep-a@1.0", "pkg:docker/dep-b@2.0"},
				},
			},
		},
		{
			name: "duplicate licenses are deduplicated",
			compTrees: []*xrayUtils.BinaryGraphNode{
				{
					Id:       "gav://lib:1.0",
					Licenses: []string{"MIT", "MIT", "Apache-2.0", "MIT", "Apache-2.0"},
				},
			},
			expectedComponents: &[]cyclonedx.Component{
				{
					PackageURL: "pkg:maven/lib@1.0",
					BOMRef:     "pkg:maven/lib@1.0",
					Name:       "lib",
					Version:    "1.0",
					Type:       "library",
					Licenses: &cyclonedx.Licenses{
						{License: &cyclonedx.License{ID: "MIT"}},
						{License: &cyclonedx.License{ID: "Apache-2.0"}},
					},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			components, dependencies := CompTreeToSbom(test.compTrees...)
			assert.Equal(t, test.expectedComponents, components)
			assert.Equal(t, test.expectedDependencies, dependencies)
		})
	}
}

func TestIsMultiProject(t *testing.T) {
	tests := []struct {
		name     string
		bom      *cyclonedx.BOM
		expected bool
	}{
		{
			name: "no root",
		},
		{
			name: "single root",
			bom: &cyclonedx.BOM{
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"dep1", "dep2", "dep3"}},
					{Ref: "dep2", Dependencies: &[]string{"dep3", "dep4"}},
					{Ref: "dep4", Dependencies: &[]string{"dep5"}},
				},
			},
			expected: false,
		},
		{
			name: "multiple roots",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root1", Name: "Root 1", Version: "1.0.0", Type: "library"},
					{BOMRef: "root2", Name: "Root 2", Version: "1.0.0", Type: "library"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root1", Dependencies: &[]string{"dep1", "dep2"}},
					{Ref: "root2", Dependencies: &[]string{"dep3", "dep4"}},
					{Ref: "dep2", Dependencies: &[]string{"dep5"}},
					{Ref: "dep4", Dependencies: &[]string{"dep6"}},
				},
			},
			expected: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, IsMultiProject(test.bom))
		})
	}
}

func TestBomToFlatTree(t *testing.T) {
	bomWithComponents := &cyclonedx.BOM{
		Components: &[]cyclonedx.Component{
			{
				BOMRef:     "component1",
				Name:       "Component 1",
				Version:    "1.0.0",
				Type:       "library",
				PackageURL: "pkg:npm/component1@1.0.0",
			},
			{
				BOMRef: "3fac3b2",
				Name:   path.Join("path", "to", "file.txt"),
				Type:   "file",
			},
			{
				BOMRef:     "component2",
				Name:       "Component 2",
				Version:    "2.0.0",
				Type:       "library",
				PackageURL: "pkg:golang/component2@2.0.0",
			},
		},
	}
	tests := []struct {
		name              string
		bom               *cyclonedx.BOM
		toXrayComponentId bool
		expected          *xrayUtils.GraphNode
	}{
		{
			name:     "No components",
			bom:      cyclonedx.NewBOM(),
			expected: &xrayUtils.GraphNode{Id: "root"},
		},
		{
			name: "BOM with components",
			bom:  bomWithComponents,
			expected: &xrayUtils.GraphNode{
				Id: "root",
				Nodes: []*xrayUtils.GraphNode{
					{Id: "pkg:npm/component1@1.0.0"},
					{Id: "pkg:golang/component2@2.0.0"},
				},
			},
		},
		{
			name:              "BOM with Xray components",
			bom:               bomWithComponents,
			toXrayComponentId: true,
			expected: &xrayUtils.GraphNode{
				Id: "root",
				Nodes: []*xrayUtils.GraphNode{
					{Id: "npm://component1:1.0.0"},
					{Id: "go://component2:2.0.0"},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			setParentsToTestNodes(nil, test.expected)
			assert.Equal(t, test.expected, BomToFlatTree(test.bom, test.toXrayComponentId), "Flat tree should match expected structure")
		})
	}
}

func TestBomToFullTree(t *testing.T) {
	tests := []struct {
		name            string
		bom             *cyclonedx.BOM
		isBuildInfoXray bool
		expected        []*xrayUtils.GraphNode
	}{
		{
			name: "BOM with no libraries",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{
						BOMRef: "3fac3b2",
						Name:   path.Join("path", "to", "file.txt"),
						Type:   "file",
					},
				},
			},
			expected: []*xrayUtils.GraphNode{},
		},
		{
			name: "BOM with one tree",
			bom:  getTestBom(true),
			expected: []*xrayUtils.GraphNode{
				{
					Id: "pkg:npm/root@1.0.0",
					Nodes: []*xrayUtils.GraphNode{
						{
							Id:    "pkg:npm/component1@1.0.0",
							Nodes: []*xrayUtils.GraphNode{{Id: "pkg:npm/component2@2.1.2"}},
						},
						{
							Id:    "pkg:npm/component2@2.0.0",
							Nodes: []*xrayUtils.GraphNode{{Id: "pkg:npm/component4@4.0.0"}},
						},
						{
							Id: "pkg:npm/component3@3.0.0",
							Nodes: []*xrayUtils.GraphNode{
								{
									Id:    "pkg:npm/component2@2.0.0",
									Nodes: []*xrayUtils.GraphNode{{Id: "pkg:npm/component4@4.0.0"}},
								},
							},
						},
					},
				},
			},
		},
		{
			name:            "BOM with one tree (converted to xray-component-id)",
			isBuildInfoXray: true,
			bom:             getTestBom(true),
			expected: []*xrayUtils.GraphNode{
				{
					Id: "npm://root:1.0.0",
					Nodes: []*xrayUtils.GraphNode{
						{
							Id:    "npm://component1:1.0.0",
							Nodes: []*xrayUtils.GraphNode{{Id: "npm://component2:2.1.2"}},
						},
						{
							Id:    "npm://component2:2.0.0",
							Nodes: []*xrayUtils.GraphNode{{Id: "npm://component4:4.0.0"}},
						},
						{
							Id: "npm://component3:3.0.0",
							Nodes: []*xrayUtils.GraphNode{
								{
									Id:    "npm://component2:2.0.0",
									Nodes: []*xrayUtils.GraphNode{{Id: "npm://component4:4.0.0"}},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "BOM with multiple trees",
			bom:  getTestBom(false),
			expected: []*xrayUtils.GraphNode{
				{
					Id: "pkg:npm/root@1.0.0",
					Nodes: []*xrayUtils.GraphNode{
						{
							Id:    "pkg:npm/component1@1.0.0",
							Nodes: []*xrayUtils.GraphNode{{Id: "pkg:npm/component2@2.1.2"}},
						},
						{
							Id:    "pkg:npm/component2@2.0.0",
							Nodes: []*xrayUtils.GraphNode{{Id: "pkg:npm/component4@4.0.0"}},
						},
						{
							Id: "pkg:npm/component3@3.0.0",
							Nodes: []*xrayUtils.GraphNode{
								{
									Id:    "pkg:npm/component2@2.0.0",
									Nodes: []*xrayUtils.GraphNode{{Id: "pkg:npm/component4@4.0.0"}},
								},
							},
						},
					},
				},
				{
					Id: "pkg:golang/root@v1.0.0",
					Nodes: []*xrayUtils.GraphNode{
						{
							Id: "pkg:golang/component1@v1.0.0",
							Nodes: []*xrayUtils.GraphNode{
								{Id: "pkg:golang/component2@v2.0.0"},
								{Id: "pkg:golang/component3@v3.0.0"},
							},
						},
						{
							Id: "pkg:golang/component2@v2.0.0",
						},
					},
				},
			},
		},
		{
			name:            "BOM with multiple trees (converted to xray-component-id)",
			isBuildInfoXray: true,
			bom:             getTestBom(false),
			expected: []*xrayUtils.GraphNode{
				{
					Id: "npm://root:1.0.0",
					Nodes: []*xrayUtils.GraphNode{
						{
							Id:    "npm://component1:1.0.0",
							Nodes: []*xrayUtils.GraphNode{{Id: "npm://component2:2.1.2"}},
						},
						{
							Id:    "npm://component2:2.0.0",
							Nodes: []*xrayUtils.GraphNode{{Id: "npm://component4:4.0.0"}},
						},
						{
							Id: "npm://component3:3.0.0",
							Nodes: []*xrayUtils.GraphNode{
								{
									Id:    "npm://component2:2.0.0",
									Nodes: []*xrayUtils.GraphNode{{Id: "npm://component4:4.0.0"}},
								},
							},
						},
					},
				},
				{
					Id: "go://root:v1.0.0",
					Nodes: []*xrayUtils.GraphNode{
						{
							Id: "go://component1:v1.0.0",
							Nodes: []*xrayUtils.GraphNode{
								{Id: "go://component2:v2.0.0"},
								{Id: "go://component3:v3.0.0"},
							},
						},
						{
							Id: "go://component2:v2.0.0",
						},
					},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, root := range test.expected {
				setParentsToTestNodes(nil, root)
			}
			result := BomToFullTree(test.bom, test.isBuildInfoXray)
			assert.ElementsMatch(t, test.expected, result)
		})
	}
}

func getTestBom(oneRoot bool) *cyclonedx.BOM {
	bom := &cyclonedx.BOM{
		Components: &[]cyclonedx.Component{
			{
				// Root component
				BOMRef:     "npm:root:1.0.0",
				Name:       "root",
				Version:    "1.0.0",
				Type:       "library",
				PackageURL: "pkg:npm/root@1.0.0",
			},
			{

				BOMRef:     "npm:component1:1.0.0",
				Name:       "Component 1",
				Version:    "1.0.0",
				Type:       "library",
				PackageURL: "pkg:npm/component1@1.0.0",
			},
			{
				BOMRef: "3fac3b2",
				Name:   path.Join("path", "to", "file.txt"),
				Type:   "file",
			},
			{
				BOMRef:     "npm:component2:2.0.0",
				Name:       "Component 2",
				Version:    "2.0.0",
				Type:       "library",
				PackageURL: "pkg:npm/component2@2.0.0",
			},
			{
				BOMRef:     "npm:component2:2.1.2",
				Name:       "Component 2",
				Version:    "2.1.2",
				Type:       "library",
				PackageURL: "pkg:npm/component2@2.1.2",
			},
			{
				BOMRef:     "npm:component3:3.0.0",
				Name:       "Component 3",
				Version:    "3.0.0",
				Type:       "library",
				PackageURL: "pkg:npm/component3@3.0.0",
			},
			{
				BOMRef:     "npm:component4:4.0.0",
				Name:       "Component 4",
				Version:    "4.0.0",
				Type:       "library",
				PackageURL: "pkg:npm/component4@4.0.0",
			},
		},
		Dependencies: &[]cyclonedx.Dependency{
			{
				Ref:          "npm:root:1.0.0",
				Dependencies: &[]string{"npm:component1:1.0.0", "npm:component2:2.0.0", "npm:component3:3.0.0"},
			},
			{
				Ref:          "npm:component2:2.0.0",
				Dependencies: &[]string{"npm:component4:4.0.0"},
			},
			{
				Ref:          "npm:component1:1.0.0",
				Dependencies: &[]string{"npm:component2:2.1.2"},
			},
			{
				Ref:          "npm:component3:3.0.0",
				Dependencies: &[]string{"npm:component2:2.0.0"},
			},
		},
	}
	if oneRoot {
		return bom
	}
	// Multiple roots case
	*bom.Components = append(*bom.Components,
		// Root 2
		cyclonedx.Component{
			BOMRef:     "golang:root:v1.0.0",
			Name:       "root",
			Version:    "v1.0.0",
			Type:       "library",
			PackageURL: "pkg:golang/root@v1.0.0",
		},
		// Component 1
		cyclonedx.Component{
			BOMRef:     "golang:component1:v1.0.0",
			Name:       "Component 1",
			Version:    "v1.0.0",
			Type:       "library",
			PackageURL: "pkg:golang/component1@v1.0.0",
		},
		// Component 2
		cyclonedx.Component{
			BOMRef:     "golang:component2:v2.0.0",
			Name:       "Component 2",
			Version:    "v2.0.0",
			Type:       "library",
			PackageURL: "pkg:golang/component2@v2.0.0",
		},
		// Component 3
		cyclonedx.Component{
			BOMRef:     "golang:component3:v3.0.0",
			Name:       "Component 3",
			Version:    "v3.0.0",
			Type:       "library",
			PackageURL: "pkg:golang/component3@v3.0.0",
		},
	)
	*bom.Dependencies = append(*bom.Dependencies,
		cyclonedx.Dependency{
			Ref:          "golang:root:v1.0.0",
			Dependencies: &[]string{"golang:component1:v1.0.0", "golang:component2:v2.0.0"},
		},
		cyclonedx.Dependency{
			Ref:          "golang:component1:v1.0.0",
			Dependencies: &[]string{"golang:component2:v2.0.0", "golang:component3:v3.0.0"},
		},
	)
	return bom
}

func setParentsToTestNodes(parent *xrayUtils.GraphNode, nodes ...*xrayUtils.GraphNode) {
	for _, node := range nodes {
		node.Parent = parent
		setParentsToTestNodes(node, node.Nodes...)
	}
}

func TestBomToFullCompTree(t *testing.T) {
	tests := []struct {
		name         string
		bom          *cyclonedx.BOM
		isXrayCompId bool
		expected     []*xrayUtils.BinaryGraphNode
	}{
		{
			name: "BOM with no libraries",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{
						BOMRef: "8624ef95f4305969d180d3b1eab81bef",
						Name:   path.Join("path", "to", "binary.jar"),
						Type:   "file",
					},
				},
			},
			expected: []*xrayUtils.BinaryGraphNode{},
		},
		{
			name: "BOM with component no dependencies",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{
						BOMRef:     "generic://log4j-core-2.17.1.jar",
						Name:       "log4j-core-2.17.1.jar",
						Type:       "library",
						PackageURL: "pkg:generic/log4j-core-2.17.1.jar",
					},
				},
			},
			expected: []*xrayUtils.BinaryGraphNode{
				{
					Id: "pkg:generic/log4j-core-2.17.1.jar",
				},
			},
		},
		{
			name: "Binary file BOM",
			bom:  getBinaryTestBom(true),
			expected: []*xrayUtils.BinaryGraphNode{
				{
					Id:       "pkg:generic/binary-2.jar",
					Sha1:     "c8637440d377d5af307b8e4689148a12cf078807",
					Sha256:   "a3ddf66ccb764afcc56cc0d0c054dea842ee6b9db44bd2e0e9a7f421fbbb088e",
					Licenses: []string{"Apache-2.0"},
					Path:     "binary-2.jar",
					Nodes: []*xrayUtils.BinaryGraphNode{
						{
							Id:     "pkg:maven/com.google.code.findbugs:jsr305@3.0.2",
							Sha1:   "fbc25c55a6f50643a13473b762dd67857de459d5",
							Sha256: "000000000000000000000000fbc25c55a6f50643a13473b762dd67857de459d5",
							Path:   "META-INF/maven/com.google.code.findbugs/jsr305/pom.xml",
						},
						{
							Id:       "pkg:maven/commons-lang:commons-lang@2.4",
							Sha1:     "c0bf256037c9b26d203c4b1fca4e3a1d4d8caf63",
							Licenses: []string{"Apache-2.0"},
							Path:     "META-INF/maven/commons-lang/commons-lang/pom.xml",
						},
					},
				},
			},
		},
		{
			name:         "Binary file BOM (converted to xray-component-id)",
			bom:          getBinaryTestBom(true),
			isXrayCompId: true,
			expected: []*xrayUtils.BinaryGraphNode{
				{
					Id:       "generic://binary-2.jar",
					Sha1:     "c8637440d377d5af307b8e4689148a12cf078807",
					Sha256:   "a3ddf66ccb764afcc56cc0d0c054dea842ee6b9db44bd2e0e9a7f421fbbb088e",
					Licenses: []string{"Apache-2.0"},
					Path:     "binary-2.jar",
					Nodes: []*xrayUtils.BinaryGraphNode{
						{
							Id:     "gav://com.google.code.findbugs:jsr305:3.0.2",
							Sha1:   "fbc25c55a6f50643a13473b762dd67857de459d5",
							Sha256: "000000000000000000000000fbc25c55a6f50643a13473b762dd67857de459d5",
							Path:   "META-INF/maven/com.google.code.findbugs/jsr305/pom.xml",
						},
						{
							Id:       "gav://commons-lang:commons-lang:2.4",
							Sha1:     "c0bf256037c9b26d203c4b1fca4e3a1d4d8caf63",
							Licenses: []string{"Apache-2.0"},
							Path:     "META-INF/maven/commons-lang/commons-lang/pom.xml",
						},
					},
				},
			},
		},
		{
			name: "Multiple binaries BOM",
			bom:  getBinaryTestBom(false),
			expected: []*xrayUtils.BinaryGraphNode{
				{
					Id:       "pkg:generic/binary-2.jar",
					Sha1:     "c8637440d377d5af307b8e4689148a12cf078807",
					Sha256:   "a3ddf66ccb764afcc56cc0d0c054dea842ee6b9db44bd2e0e9a7f421fbbb088e",
					Licenses: []string{"Apache-2.0"},
					Path:     "binary-2.jar",
					Nodes: []*xrayUtils.BinaryGraphNode{
						{
							Id:     "pkg:maven/com.google.code.findbugs:jsr305@3.0.2",
							Sha1:   "fbc25c55a6f50643a13473b762dd67857de459d5",
							Sha256: "000000000000000000000000fbc25c55a6f50643a13473b762dd67857de459d5",
							Path:   "META-INF/maven/com.google.code.findbugs/jsr305/pom.xml",
						},
						{
							Id:       "pkg:maven/commons-lang:commons-lang@2.4",
							Sha1:     "c0bf256037c9b26d203c4b1fca4e3a1d4d8caf63",
							Licenses: []string{"Apache-2.0"},
							Path:     "META-INF/maven/commons-lang/commons-lang/pom.xml",
						},
					},
				},
				{
					Id:     "pkg:docker/docker.io/library/nginx@1.27-alpine",
					Sha1:   "b79749300dc03448c42b7005a11afff9cc40eba5",
					Sha256: "336c419faa875b96017a062e4b94b0e2840ab032d67935042acec36ec24f6d63",
					Path:   "/docker.io/library/nginx/1.27-alpine/manifest.json",
					Nodes: []*xrayUtils.BinaryGraphNode{
						{
							Id:     "pkg:generic/sha256__534a70dc82967ee32184e13d28ea485e909b20d3f13d553122bab3e4de03b50c.tar",
							Sha256: "534a70dc82967ee32184e13d28ea485e909b20d3f13d553122bab3e4de03b50c",
							Path:   "sha256__534a70dc82967ee32184e13d28ea485e909b20d3f13d553122bab3e4de03b50c.tar",
							Nodes: []*xrayUtils.BinaryGraphNode{
								{
									Id:       "pkg:alpine/alpine-baselayout@3.6.5-r0",
									Licenses: []string{"GPL-2.0-only"},
									Path:     "3.20:alpine-baselayout:3.6.5-r0",
								},
							},
						},
						{
							Id:     "pkg:generic/scripts.tar",
							Sha1:   "8c9c1d3b4ef3c8e95ee08625198453b8868a916f",
							Sha256: "6955e7ad2d1222ef20a2de04bfa6a94d33d64e529cfc99217a7123b9fe2222b2",
							Path:   "lib/apk/db/scripts.tar",
						},
					},
				},
			},
		},
		{
			name:         "Multiple binaries BOM (converted to xray-component-id)",
			bom:          getBinaryTestBom(false),
			isXrayCompId: true,
			expected: []*xrayUtils.BinaryGraphNode{
				{
					Id:       "generic://binary-2.jar",
					Sha1:     "c8637440d377d5af307b8e4689148a12cf078807",
					Sha256:   "a3ddf66ccb764afcc56cc0d0c054dea842ee6b9db44bd2e0e9a7f421fbbb088e",
					Licenses: []string{"Apache-2.0"},
					Path:     "binary-2.jar",
					Nodes: []*xrayUtils.BinaryGraphNode{
						{
							Id:     "gav://com.google.code.findbugs:jsr305:3.0.2",
							Sha1:   "fbc25c55a6f50643a13473b762dd67857de459d5",
							Sha256: "000000000000000000000000fbc25c55a6f50643a13473b762dd67857de459d5",
							Path:   "META-INF/maven/com.google.code.findbugs/jsr305/pom.xml",
						},
						{
							Id:       "gav://commons-lang:commons-lang:2.4",
							Sha1:     "c0bf256037c9b26d203c4b1fca4e3a1d4d8caf63",
							Licenses: []string{"Apache-2.0"},
							Path:     "META-INF/maven/commons-lang/commons-lang/pom.xml",
						},
					},
				},
				{
					Id:     "docker://docker.io/library/nginx:1.27-alpine",
					Sha1:   "b79749300dc03448c42b7005a11afff9cc40eba5",
					Sha256: "336c419faa875b96017a062e4b94b0e2840ab032d67935042acec36ec24f6d63",
					Path:   "/docker.io/library/nginx/1.27-alpine/manifest.json",
					Nodes: []*xrayUtils.BinaryGraphNode{
						{
							Id:     "generic://sha256__534a70dc82967ee32184e13d28ea485e909b20d3f13d553122bab3e4de03b50c.tar",
							Sha256: "534a70dc82967ee32184e13d28ea485e909b20d3f13d553122bab3e4de03b50c",
							Path:   "sha256__534a70dc82967ee32184e13d28ea485e909b20d3f13d553122bab3e4de03b50c.tar",
							Nodes: []*xrayUtils.BinaryGraphNode{
								{
									Id:       "alpine://alpine-baselayout:3.6.5-r0",
									Licenses: []string{"GPL-2.0-only"},
									Path:     "3.20:alpine-baselayout:3.6.5-r0",
								},
							},
						},
						{
							Id:     "generic://scripts.tar",
							Sha1:   "8c9c1d3b4ef3c8e95ee08625198453b8868a916f",
							Sha256: "6955e7ad2d1222ef20a2de04bfa6a94d33d64e529cfc99217a7123b9fe2222b2",
							Path:   "lib/apk/db/scripts.tar",
						},
					},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := BomToFullCompTree(test.bom, test.isXrayCompId)
			assert.ElementsMatch(t, test.expected, result)
		})
	}
}

func getBinaryTestBom(oneBinary bool) *cyclonedx.BOM {
	bom := &cyclonedx.BOM{
		Components: &[]cyclonedx.Component{
			{
				// Root component
				BOMRef:     "generic://binary-2.jar",
				Name:       "binary-2.jar",
				Type:       "library",
				PackageURL: "pkg:generic/binary-2.jar",
				Hashes: &[]cyclonedx.Hash{
					{
						Algorithm: "SHA-1",
						Value:     "c8637440d377d5af307b8e4689148a12cf078807",
					},
					{
						Algorithm: "SHA-256",
						Value:     "a3ddf66ccb764afcc56cc0d0c054dea842ee6b9db44bd2e0e9a7f421fbbb088e",
					},
				},
				Licenses: &cyclonedx.Licenses{
					{
						License: &cyclonedx.License{ID: "Apache-2.0"},
					},
				},
				Evidence: &cyclonedx.Evidence{
					Occurrences: &[]cyclonedx.EvidenceOccurrence{
						{
							Location: "binary-2.jar",
						},
					},
				},
			},
			{
				// Direct dependency
				BOMRef:     "maven:com.google.code.findbugs:jsr305:3.0.2",
				Name:       "com.google.code.findbugs:jsr305",
				Version:    "3.0.2",
				Type:       "library",
				PackageURL: "pkg:maven/com.google.code.findbugs:jsr305@3.0.2",
				Hashes: &[]cyclonedx.Hash{
					{
						Algorithm: "SHA-1",
						Value:     "fbc25c55a6f50643a13473b762dd67857de459d5",
					},
					{
						Algorithm: "SHA-256",
						Value:     "000000000000000000000000fbc25c55a6f50643a13473b762dd67857de459d5",
					},
				},
				Evidence: &cyclonedx.Evidence{
					Occurrences: &[]cyclonedx.EvidenceOccurrence{
						{
							Location: "META-INF/maven/com.google.code.findbugs/jsr305/pom.xml",
						},
					},
				},
			},
			{
				// Direct dependency
				BOMRef:     "maven:commons-lang:commons-lang:2.4",
				Name:       "commons-lang:commons-lang",
				Version:    "2.4",
				Type:       "library",
				PackageURL: "pkg:maven/commons-lang:commons-lang@2.4",
				Hashes: &[]cyclonedx.Hash{
					{
						Algorithm: "SHA-1",
						Value:     "c0bf256037c9b26d203c4b1fca4e3a1d4d8caf63",
					},
				},
				Licenses: &cyclonedx.Licenses{
					{
						License: &cyclonedx.License{ID: "Apache-2.0"},
					},
				},
				Evidence: &cyclonedx.Evidence{
					Occurrences: &[]cyclonedx.EvidenceOccurrence{
						{
							Location: "META-INF/maven/commons-lang/commons-lang/pom.xml",
						},
					},
				},
			},
		},
		Dependencies: &[]cyclonedx.Dependency{
			{
				Ref:          "generic://binary-2.jar",
				Dependencies: &[]string{"maven:com.google.code.findbugs:jsr305:3.0.2", "maven:commons-lang:commons-lang:2.4"},
			},
		},
	}
	if oneBinary {
		return bom
	}
	*bom.Components = append(*bom.Components,
		cyclonedx.Component{
			// Root Docker component
			BOMRef:     "docker:docker.io/library/nginx:1.27-alpine",
			Name:       "docker.io/library/nginx",
			Version:    "1.27-alpine",
			Type:       "library",
			PackageURL: "pkg:docker/docker.io/library/nginx@1.27-alpine",
			Hashes: &[]cyclonedx.Hash{
				{
					Algorithm: "SHA-1",
					Value:     "b79749300dc03448c42b7005a11afff9cc40eba5",
				},
				{
					Algorithm: "SHA-256",
					Value:     "336c419faa875b96017a062e4b94b0e2840ab032d67935042acec36ec24f6d63",
				},
			},
			Evidence: &cyclonedx.Evidence{
				Occurrences: &[]cyclonedx.EvidenceOccurrence{
					{
						Location: "/docker.io/library/nginx/1.27-alpine/manifest.json",
					},
				},
			},
		},
		cyclonedx.Component{
			// Direct dependency
			BOMRef:     "generic:sha256__534a70dc82967ee32184e13d28ea485e909b20d3f13d553122bab3e4de03b50c.tar",
			Name:       "sha256__534a70dc82967ee32184e13d28ea485e909b20d3f13d553122bab3e4de03b50c.tar",
			Type:       "library",
			PackageURL: "pkg:generic/sha256__534a70dc82967ee32184e13d28ea485e909b20d3f13d553122bab3e4de03b50c.tar",
			Hashes: &[]cyclonedx.Hash{
				{
					Algorithm: "SHA-256",
					Value:     "534a70dc82967ee32184e13d28ea485e909b20d3f13d553122bab3e4de03b50c",
				},
			},
			Evidence: &cyclonedx.Evidence{
				Occurrences: &[]cyclonedx.EvidenceOccurrence{
					{
						Location: "sha256__534a70dc82967ee32184e13d28ea485e909b20d3f13d553122bab3e4de03b50c.tar",
					},
				},
			},
		},
		cyclonedx.Component{
			// Transitive dependency
			BOMRef:     "alpine:3.20:alpine-baselayout:3.6.5-r0",
			Name:       "alpine:3.20:alpine-baselayout",
			Version:    "3.6.5-r0",
			Type:       "library",
			PackageURL: "pkg:alpine/alpine-baselayout@3.6.5-r0",
			Licenses: &cyclonedx.Licenses{
				{
					License: &cyclonedx.License{ID: "GPL-2.0-only"},
				},
			},
			Evidence: &cyclonedx.Evidence{
				Occurrences: &[]cyclonedx.EvidenceOccurrence{
					{
						Location: "3.20:alpine-baselayout:3.6.5-r0",
					},
				},
			},
		},
		cyclonedx.Component{
			BOMRef:     "generic:scripts.tar",
			Name:       "scripts.tar",
			Type:       "library",
			PackageURL: "pkg:generic/scripts.tar",
			Hashes: &[]cyclonedx.Hash{
				{
					Algorithm: "SHA-1",
					Value:     "8c9c1d3b4ef3c8e95ee08625198453b8868a916f",
				},
				{
					Algorithm: "SHA-256",
					Value:     "6955e7ad2d1222ef20a2de04bfa6a94d33d64e529cfc99217a7123b9fe2222b2",
				},
			},
			Evidence: &cyclonedx.Evidence{
				Occurrences: &[]cyclonedx.EvidenceOccurrence{
					{
						Location: "lib/apk/db/scripts.tar",
					},
				},
			},
		},
	)
	*bom.Dependencies = append(*bom.Dependencies,
		cyclonedx.Dependency{
			Ref:          "docker:docker.io/library/nginx:1.27-alpine",
			Dependencies: &[]string{"generic:sha256__534a70dc82967ee32184e13d28ea485e909b20d3f13d553122bab3e4de03b50c.tar", "generic:scripts.tar"},
		},
		cyclonedx.Dependency{
			Ref:          "generic:sha256__534a70dc82967ee32184e13d28ea485e909b20d3f13d553122bab3e4de03b50c.tar",
			Dependencies: &[]string{"alpine:3.20:alpine-baselayout:3.6.5-r0"},
		},
	)
	return bom
}

func TestScanResponseToSbom(t *testing.T) {
	tests := []struct {
		name     string
		response services.ScanResponse
		expected *cyclonedx.BOM
	}{
		{
			name:     "Empty response",
			response: services.ScanResponse{},
			expected: &cyclonedx.BOM{},
		},
		{
			name: "Response with content",
			response: services.ScanResponse{
				Vulnerabilities: []services.Vulnerability{
					{
						Summary:  "Test Vulnerability",
						Severity: "High",
						IssueId:  "XRAY-1234",
						Cves: []services.Cve{
							{
								Id:           "CVE-2023-1234",
								CvssV2Score:  "7.5",
								CvssV2Vector: "AV:N/AC:L/Au:N/C:P/I:P/A:P",
								CvssV3Score:  "9.8",
								CvssV3Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
								Cwe:          []string{"CWE-79"},
								CweDetails: map[string]services.Cwe{
									"CWE-79": {
										Name:        "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
										Description: "The application does not properly neutralize or incorrectly neutralizes user input before it is placed in a web page that is served to other users.",
										Categories: []services.CweCategory{
											{
												Category: "Input Validation and Representation",
												Rank:     "High",
											},
										},
									},
								},
							},
						},
						Components: map[string]services.Component{
							"npm://example-component:1.0.0": {
								ImpactPaths: [][]services.ImpactPathNode{
									{
										{
											ComponentId: "root",
										},
										{
											ComponentId: "npm://example-component:1.0.0",
											FullPath:    "lib/example.js",
										},
									},
								},
								Cpes: []string{"cpe:2.3:a:example:example-component:1.0.0:*:*:*:*:*:*:*"},
							},
							"npm://another-component:2.0.0": {
								ImpactPaths: [][]services.ImpactPathNode{
									{
										{
											ComponentId: "root",
										},
										{
											ComponentId: "npm://example-component:1.0.0",
										},
										{
											ComponentId: "npm://another-component:2.0.0",
										},
									},
								},
								FixedVersions: []string{"2.1.0", "2.2.0"},
							},
						},
						References: []string{"https://example.com/vuln/XRAY-1234"},
						ExtendedInformation: &services.ExtendedInformation{
							ShortDescription:      "Test Vulnerability extended information short description",
							FullDescription:       "Test Vulnerability extended information description",
							Remediation:           "Test Vulnerability extended information recommendation",
							JfrogResearchSeverity: "Low",
							JfrogResearchSeverityReasons: []services.JfrogResearchSeverityReason{{
								Name:        "Test Reason",
								Description: "Test Reason Description",
								IsPositive:  true,
							}},
						},
						Technology: "npm",
					},
					{
						Summary:  "Another Vulnerability No Cve",
						Severity: "Medium",
						IssueId:  "XRAY-5678",
						Components: map[string]services.Component{
							"npm://example-component:1.0.0": {
								ImpactPaths: [][]services.ImpactPathNode{
									{
										{
											ComponentId: "root",
										},
										{
											ComponentId: "npm://example-component:1.0.0",
										},
									},
								},
							},
							"npm://other-component:3.0.0": {
								ImpactPaths: [][]services.ImpactPathNode{
									{
										{
											ComponentId: "root",
										},
										{
											ComponentId: "npm://other-component:3.0.0",
										},
									},
								},
							},
						},
						Technology: "npm",
					},
				},
				Licenses: []services.License{{
					Name: "Apache-2.0",
					Key:  "Apache-2.0-Key",
					Components: map[string]services.Component{
						"npm://example-component:1.0.0": {
							ImpactPaths: [][]services.ImpactPathNode{
								{
									{ComponentId: "root"},
									{ComponentId: "npm://example-component:1.0.0"},
								},
							},
						},
					},
				}},
			},
			expected: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{
						BOMRef:     "pkg:npm/example-component@1.0.0",
						Name:       "example-component",
						Version:    "1.0.0",
						Type:       "library",
						PackageURL: "pkg:npm/example-component@1.0.0",
						Licenses: &cyclonedx.Licenses{
							{
								License: &cyclonedx.License{
									ID: "Apache-2.0-Key",
								},
							},
						},
					},
					{
						BOMRef:     "pkg:npm/another-component@2.0.0",
						Name:       "another-component",
						Version:    "2.0.0",
						Type:       "library",
						PackageURL: "pkg:npm/another-component@2.0.0",
					},
					{
						BOMRef:     "pkg:npm/other-component@3.0.0",
						Name:       "other-component",
						Version:    "3.0.0",
						Type:       "library",
						PackageURL: "pkg:npm/other-component@3.0.0",
					},
				},
				Vulnerabilities: &[]cyclonedx.Vulnerability{
					{
						BOMRef: "CVE-2023-1234",
						ID:     "XRAY-1234",
						Source: &cyclonedx.Source{
							Name: utils.XrayToolName,
						},
						Description: "Test Vulnerability",
						Detail:      "Test Vulnerability extended information description",
						Affects: &[]cyclonedx.Affects{
							{
								Ref: "pkg:npm/example-component@1.0.0",
								Range: &[]cyclonedx.AffectedVersions{
									{
										Version: "1.0.0",
										Status:  cyclonedx.VulnerabilityStatusAffected,
									},
								},
							},
							{
								Ref: "pkg:npm/another-component@2.0.0",
								Range: &[]cyclonedx.AffectedVersions{
									{
										Version: "2.0.0",
										Status:  cyclonedx.VulnerabilityStatusAffected,
									},
									{
										Version: "2.1.0",
										Status:  cyclonedx.VulnerabilityStatusNotAffected,
									},
									{
										Version: "2.2.0",
										Status:  cyclonedx.VulnerabilityStatusNotAffected,
									},
								},
							},
						},
						References: &[]cyclonedx.VulnerabilityReference{
							{
								Source: &cyclonedx.Source{
									URL: "https://example.com/vuln/XRAY-1234",
								},
							},
						},
						CWEs: &[]int{79},
						Ratings: &[]cyclonedx.VulnerabilityRating{
							{
								Source: &cyclonedx.Source{
									Name: utils.XrayToolName,
								},
								Method: cyclonedx.ScoringMethodCVSSv2,
								Score:  utils.NewFloat64Ptr(7.5),
								Vector: "AV:N/AC:L/Au:N/C:P/I:P/A:P",
							},
							{
								Source: &cyclonedx.Source{
									Name: utils.XrayToolName,
								},
								Method: cyclonedx.ScoringMethodCVSSv3,
								Score:  utils.NewFloat64Ptr(9.8),
								Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
							},
							{
								Source: &cyclonedx.Source{
									Name: utils.XrayToolName,
								},
								Severity: cyclonedx.SeverityHigh,
								Score:    utils.NewFloat64Ptr(8.9),
								Method:   cyclonedx.ScoringMethodOther,
							},
						},
					},
					{
						BOMRef: "XRAY-5678",
						ID:     "XRAY-5678",
						Source: &cyclonedx.Source{
							Name: utils.XrayToolName,
						},
						Description: "Another Vulnerability No Cve",
						Affects: &[]cyclonedx.Affects{
							{
								Ref: "pkg:npm/example-component@1.0.0",
								Range: &[]cyclonedx.AffectedVersions{
									{
										Version: "1.0.0",
										Status:  cyclonedx.VulnerabilityStatusAffected,
									},
								},
							},
							{
								Ref: "pkg:npm/other-component@3.0.0",
								Range: &[]cyclonedx.AffectedVersions{
									{
										Version: "3.0.0",
										Status:  cyclonedx.VulnerabilityStatusAffected,
									},
								},
							},
						},
						Ratings: &[]cyclonedx.VulnerabilityRating{
							{
								Source: &cyclonedx.Source{
									Name: utils.XrayToolName,
								},
								Severity: cyclonedx.SeverityMedium,
								Score:    utils.NewFloat64Ptr(6.9),
								Method:   cyclonedx.ScoringMethodOther,
							},
						},
					},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			// Prepare expected
			expected := cyclonedx.NewBOM()
			expected.Components = test.expected.Components
			expected.Dependencies = test.expected.Dependencies
			expected.Vulnerabilities = test.expected.Vulnerabilities
			// Sort affects in vulnerabilities for consistent comparison
			if expected.Vulnerabilities != nil {
				for _, vuln := range *expected.Vulnerabilities {
					if vuln.Affects != nil {
						sort.Slice(*vuln.Affects, func(i, j int) bool {
							return (*vuln.Affects)[i].Ref < (*vuln.Affects)[j].Ref
						})
					}
				}
			}
			// Run test
			destination := cyclonedx.NewBOM()
			assert.NoError(t, ScanResponseToSbom(destination, test.response))
			// Sort affects in vulnerabilities for consistent comparison
			if destination.Vulnerabilities != nil {
				for _, vuln := range *destination.Vulnerabilities {
					if vuln.Affects != nil {
						sort.Slice(*vuln.Affects, func(i, j int) bool {
							return (*vuln.Affects)[i].Ref < (*vuln.Affects)[j].Ref
						})
					}
				}
			}
			// Validate
			if expected.Components == nil {
				assert.Nil(t, destination.Components)
			} else {
				assert.ElementsMatch(t, *expected.Components, *destination.Components)
			}
			if expected.Dependencies == nil {
				assert.Nil(t, destination.Dependencies)
			} else {
				assert.ElementsMatch(t, *expected.Dependencies, *destination.Dependencies)
			}
			if expected.Vulnerabilities == nil {
				assert.Nil(t, destination.Vulnerabilities)
			} else {
				assert.ElementsMatch(t, *expected.Vulnerabilities, *destination.Vulnerabilities)
			}
		})
	}
}

func TestExtractCdxDependenciesCves(t *testing.T) {
	tests := []struct {
		name                 string
		bom                  *cyclonedx.BOM
		expectedDirectCves   []string
		expectedIndirectCves []string
	}{
		{
			name:                 "Empty response",
			bom:                  &cyclonedx.BOM{},
			expectedDirectCves:   []string{},
			expectedIndirectCves: []string{},
		},
		{
			name: "Response with vulnerabilities",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{
						BOMRef:     "npm:root:1.0.0",
						Name:       "root",
						Version:    "1.0.0",
						Type:       "library",
						PackageURL: "pkg:npm/root@1.0.0",
					},
					{
						BOMRef:     "npm:component1:1.0.0",
						Name:       "component1",
						Version:    "1.0.0",
						Type:       "library",
						PackageURL: "pkg:npm/component1@1.0.0",
					},
					{
						BOMRef:     "npm:component2:2.0.0",
						Name:       "component2",
						Version:    "2.0.0",
						Type:       "library",
						PackageURL: "pkg:npm/component2@2.0.0",
					},
					{
						BOMRef:     "npm:component3:3.0.0",
						Name:       "component3",
						Version:    "3.0.0",
						Type:       "library",
						PackageURL: "pkg:npm/component3@3.0.0",
					},
					{
						BOMRef:     "npm:component4:4.0.0",
						Name:       "component4",
						Version:    "4.0.0",
						Type:       "library",
						PackageURL: "pkg:npm/component4@4.0.0",
					},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{
						Ref:          "npm:root:1.0.0",
						Dependencies: &[]string{"npm:component1:1.0.0", "npm:component2:2.0.0", "npm:component3:3.0.0"},
					},
					{
						Ref:          "npm:component1:1.0.0",
						Dependencies: &[]string{"npm:component3:3.0.0", "npm:component4:4.0.0"},
					},
				},
				Vulnerabilities: &[]cyclonedx.Vulnerability{
					{
						BOMRef: "CVE-2023-1234",
						Affects: &[]cyclonedx.Affects{
							{
								Ref: "npm:component1:1.0.0",
							},
							{
								Ref: "npm:component2:2.0.0",
							},
						},
					},
					{
						BOMRef: "CVE-2023-5678",
						Affects: &[]cyclonedx.Affects{
							{
								Ref: "npm:component3:3.0.0",
							},
						},
					},
					{
						BOMRef: "CVE-2023-9012",
						Affects: &[]cyclonedx.Affects{
							{
								Ref: "npm:component4:4.0.0",
							},
						},
					},
				},
			},
			// component3 is a direct dependency that is also a child of component1, so its CVE is checked through both routes.
			expectedDirectCves:   []string{"CVE-2023-1234", "CVE-2023-5678"},
			expectedIndirectCves: []string{"CVE-2023-5678", "CVE-2023-9012"},
		},
		{
			name: "Direct-only and transitive-only packages are classified as before",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "npm:root:1.0.0", Name: "root", Version: "1.0.0", Type: "library", PackageURL: "pkg:npm/root@1.0.0"},
					{BOMRef: "npm:direct:1.0.0", Name: "direct", Version: "1.0.0", Type: "library", PackageURL: "pkg:npm/direct@1.0.0"},
					{BOMRef: "npm:wrapper:1.0.0", Name: "wrapper", Version: "1.0.0", Type: "library", PackageURL: "pkg:npm/wrapper@1.0.0"},
					{BOMRef: "npm:transitive:1.0.0", Name: "transitive", Version: "1.0.0", Type: "library", PackageURL: "pkg:npm/transitive@1.0.0"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "npm:root:1.0.0", Dependencies: &[]string{"npm:direct:1.0.0", "npm:wrapper:1.0.0"}},
					{Ref: "npm:wrapper:1.0.0", Dependencies: &[]string{"npm:transitive:1.0.0"}},
				},
				Vulnerabilities: &[]cyclonedx.Vulnerability{
					{BOMRef: "CVE-DIRECT", Affects: &[]cyclonedx.Affects{{Ref: "npm:direct:1.0.0"}}},
					{BOMRef: "CVE-TRANSITIVE", Affects: &[]cyclonedx.Affects{{Ref: "npm:transitive:1.0.0"}}},
				},
			},
			expectedDirectCves:   []string{"CVE-DIRECT"},
			expectedIndirectCves: []string{"CVE-TRANSITIVE"},
		},
		{
			name: "Package both declared directly and pulled in by another dependency (XRAY-167080)",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "npm:root:1.0.0", Name: "root", Version: "1.0.0", Type: "library", PackageURL: "pkg:npm/root@1.0.0"},
					{BOMRef: "npm:axios:1.7.3", Name: "axios", Version: "1.7.3", Type: "library", PackageURL: "pkg:npm/axios@1.7.3"},
					{BOMRef: "npm:wrapper:1.1.0", Name: "wrapper", Version: "1.1.0", Type: "library", PackageURL: "pkg:npm/wrapper@1.1.0"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "npm:root:1.0.0", Dependencies: &[]string{"npm:axios:1.7.3", "npm:wrapper:1.1.0"}},
					{Ref: "npm:wrapper:1.1.0", Dependencies: &[]string{"npm:axios:1.7.3"}},
				},
				Vulnerabilities: &[]cyclonedx.Vulnerability{
					{BOMRef: "CVE-AXIOS", Affects: &[]cyclonedx.Affects{{Ref: "npm:axios:1.7.3"}}},
				},
			},
			expectedDirectCves:   []string{"CVE-AXIOS"},
			expectedIndirectCves: []string{"CVE-AXIOS"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			directCves, indirectCves := ExtractCdxDependenciesCves(test.bom)
			assert.ElementsMatch(t, test.expectedDirectCves, directCves)
			assert.ElementsMatch(t, test.expectedIndirectCves, indirectCves)
		})
	}
}

func TestGetBestLocation(t *testing.T) {
	tests := []struct {
		name      string
		component formats.ComponentRow
		expected  string
	}{
		{
			name: "Component with no location",
		},
		{
			name:      "Component with preferred location",
			component: formats.ComponentRow{PreferredLocation: &formats.Location{File: "package.json"}},
			expected:  "package.json",
		},
		{
			name:      "Component with evidences (npm)",
			component: formats.ComponentRow{Evidences: []formats.Location{{File: "package.json"}, {File: "package-lock.json"}}},
			expected:  "package.json",
		},
		{
			name:      "Component with evidences (pip)",
			component: formats.ComponentRow{Evidences: []formats.Location{{File: "requirements.txt"}, {File: "requirements.lock"}}},
			expected:  "requirements.txt",
		},
		{
			name:      "Component with preferred location and evidences",
			component: formats.ComponentRow{PreferredLocation: &formats.Location{File: "package.json"}, Evidences: []formats.Location{{File: "package-lock.json"}}},
			expected:  "package.json",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, GetBestLocation(test.component))
		})
	}
}

func TestCdxEvidencesToPreferredLocation(t *testing.T) {
	tests := []struct {
		name      string
		component cyclonedx.Component
		expected  *formats.Location
	}{
		{
			name:      "Component with no location",
			component: cyclonedx.Component{Evidence: &cyclonedx.Evidence{Occurrences: &[]cyclonedx.EvidenceOccurrence{{Location: "package.json"}}}},
			expected:  &formats.Location{File: "package.json"},
		},
		{
			name:      "Component with preferred location",
			component: cyclonedx.Component{Evidence: &cyclonedx.Evidence{Occurrences: &[]cyclonedx.EvidenceOccurrence{{Location: "package.json"}}}},
			expected:  &formats.Location{File: "package.json"},
		},
		{
			name:      "Component with evidences (npm)",
			component: cyclonedx.Component{Evidence: &cyclonedx.Evidence{Occurrences: &[]cyclonedx.EvidenceOccurrence{{Location: "package.json"}, {Location: "package-lock.json"}}}},
			expected:  &formats.Location{File: "package.json"},
		},
		{
			name:      "Component with evidences (pip)",
			component: cyclonedx.Component{Evidence: &cyclonedx.Evidence{Occurrences: &[]cyclonedx.EvidenceOccurrence{{Location: "requirements.txt"}, {Location: "requirements.lock"}}}},
			expected:  &formats.Location{File: "requirements.txt"},
		},
		{
			name:      "Component with evidences (nuget prefers csproj over lock)",
			component: cyclonedx.Component{Evidence: &cyclonedx.Evidence{Occurrences: &[]cyclonedx.EvidenceOccurrence{{Location: "packages.lock.json"}, {Location: "Proj.csproj"}}}},
			expected:  &formats.Location{File: "Proj.csproj"},
		},
		{
			name:      "Component with nuget lock file only",
			component: cyclonedx.Component{Evidence: &cyclonedx.Evidence{Occurrences: &[]cyclonedx.EvidenceOccurrence{{Location: "src/packages.lock.json"}}}},
			expected:  &formats.Location{File: "src/packages.lock.json"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, CdxEvidencesToPreferredLocation(test.component))
		})
	}
}

func TestCdxEvidencesToLocations(t *testing.T) {
	tests := []struct {
		name      string
		component cyclonedx.Component
		expected  []formats.Location
	}{
		{
			name: "Component with no location",
		},
		{
			name:      "Component with preferred location",
			component: cyclonedx.Component{Evidence: &cyclonedx.Evidence{Occurrences: &[]cyclonedx.EvidenceOccurrence{{Location: "package.json"}}}},
			expected:  []formats.Location{{File: "package.json"}},
		},
		{
			name:      "Component with evidences (npm)",
			component: cyclonedx.Component{Evidence: &cyclonedx.Evidence{Occurrences: &[]cyclonedx.EvidenceOccurrence{{Location: "package.json"}, {Location: "package-lock.json"}}}},
			expected:  []formats.Location{{File: "package.json"}, {File: "package-lock.json"}},
		},
		{
			name:      "Component with evidences (pip)",
			component: cyclonedx.Component{Evidence: &cyclonedx.Evidence{Occurrences: &[]cyclonedx.EvidenceOccurrence{{Location: "requirements.txt"}, {Location: "requirements.lock"}}}},
			expected:  []formats.Location{{File: "requirements.txt"}, {File: "requirements.lock"}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, CdxEvidencesToLocations(test.component))
		})
	}
}

func TestSplitComponents(t *testing.T) {
	emptyMap := make(map[string]services.Component)
	targetNpmApp := "npm://myapp:1.0.0"
	loc := func(f string) *formats.Location { return &formats.Location{File: f} }
	tests := []struct {
		name            string
		target          string
		impacted        map[string]services.Component
		wantPackageIds  []string
		wantFixedV      [][]string
		wantDirect      [][]formats.ComponentRow
		wantImpactPaths [][][]formats.ComponentRow
	}{
		{
			name:     "empty map returns no error and empty slices",
			target:   "mvn://org.example:app:1.0.0",
			impacted: nil,
		},
		{
			name:     "empty non-nil map returns no error and empty slices",
			target:   "npm://@scope/lib:1.0.0",
			impacted: emptyMap,
		},
		{
			name:   "single component without impact paths",
			target: "mvn://com.example:lib:2.0.0",
			impacted: map[string]services.Component{
				"pkg:generic/foo@1": {
					FixedVersions: []string{"1.0.1"},
					ImpactPaths:   nil,
				},
			},
			wantPackageIds:  []string{"pkg:generic/foo@1"},
			wantFixedV:      [][]string{{"1.0.1"}},
			wantDirect:      [][]formats.ComponentRow{nil},
			wantImpactPaths: [][][]formats.ComponentRow{nil},
		},
		{
			name:   "multiple components each with one 2-node impact path",
			target: targetNpmApp,
			impacted: map[string]services.Component{
				"npm://a-vuln:1.0.0": {
					FixedVersions: []string{"1.0.1"},
					ImpactPaths: [][]services.ImpactPathNode{{
						{ComponentId: "npm://myapp:1.0.0", FullPath: "package.json"},
						{ComponentId: "npm://a-vuln:1.0.0", FullPath: "node_modules/a"},
					}},
				},
				"npm://b-vuln:1.0.0": {
					FixedVersions: []string{"1.0.0"},
					ImpactPaths: [][]services.ImpactPathNode{{
						{ComponentId: "npm://myapp:1.0.0", FullPath: "package.json"},
						{ComponentId: "npm://b-vuln:1.0.0", FullPath: "node_modules/b"},
					}},
				},
			},
			wantPackageIds: []string{"npm://a-vuln:1.0.0", "npm://b-vuln:1.0.0"},
			wantFixedV:     [][]string{{"1.0.1"}, {"1.0.0"}},
			wantDirect: [][]formats.ComponentRow{
				{{
					Id:                "npm://a-vuln:1.0.0",
					Name:              "a-vuln",
					Version:           "1.0.0",
					PreferredLocation: loc("node_modules/a"),
				}},
				{{
					Id:                "npm://b-vuln:1.0.0",
					Name:              "b-vuln",
					Version:           "1.0.0",
					PreferredLocation: loc("node_modules/b"),
				}},
			},
			wantImpactPaths: [][][]formats.ComponentRow{
				{{
					{Id: "npm://myapp:1.0.0", Name: "myapp", Version: "1.0.0", PreferredLocation: loc("package.json")},
					{Id: "npm://a-vuln:1.0.0", Name: "a-vuln", Version: "1.0.0", PreferredLocation: loc("node_modules/a")},
				}},
				{{
					{Id: "npm://myapp:1.0.0", Name: "myapp", Version: "1.0.0", PreferredLocation: loc("package.json")},
					{Id: "npm://b-vuln:1.0.0", Name: "b-vuln", Version: "1.0.0", PreferredLocation: loc("node_modules/b")},
				}},
			},
		},
		{
			name:   "one vulnerable component with two impact paths, two different direct dependencies",
			target: targetNpmApp,
			impacted: map[string]services.Component{
				"npm://a-vuln:1.0.0": {
					FixedVersions: nil,
					ImpactPaths: [][]services.ImpactPathNode{
						{
							{ComponentId: "npm://myapp:1.0.0", FullPath: "package.json"},
							{ComponentId: "npm://dep-zzz:0.0.0", FullPath: "node_modules/zzz"},
							{ComponentId: "npm://a-vuln:1.0.0", FullPath: "node_modules/a"},
						},
						{
							{ComponentId: "npm://myapp:1.0.0", FullPath: "package.json"},
							{ComponentId: "npm://dep-aaa:0.0.0", FullPath: "node_modules/aaa"},
							{ComponentId: "npm://a-vuln:1.0.0", FullPath: "node_modules/a"},
						},
					},
				},
			},
			wantPackageIds: []string{"npm://a-vuln:1.0.0"},
			wantFixedV:     [][]string{nil},
			wantDirect: [][]formats.ComponentRow{{
				{
					Id:                "npm://dep-aaa:0.0.0",
					Name:              "dep-aaa",
					Version:           "0.0.0",
					PreferredLocation: loc("node_modules/aaa"),
				},
				{
					Id:                "npm://dep-zzz:0.0.0",
					Name:              "dep-zzz",
					Version:           "0.0.0",
					PreferredLocation: loc("node_modules/zzz"),
				},
			}},
			// Direct deps and path rows are sorted by direct-dependency id (dep-aaa before dep-zzz).
			wantImpactPaths: [][][]formats.ComponentRow{{
				{
					{Id: "npm://myapp:1.0.0", Name: "myapp", Version: "1.0.0", PreferredLocation: loc("package.json")},
					{Id: "npm://dep-aaa:0.0.0", Name: "dep-aaa", Version: "0.0.0", PreferredLocation: loc("node_modules/aaa")},
					{Id: "npm://a-vuln:1.0.0", Name: "a-vuln", Version: "1.0.0", PreferredLocation: loc("node_modules/a")},
				},
				{
					{Id: "npm://myapp:1.0.0", Name: "myapp", Version: "1.0.0", PreferredLocation: loc("package.json")},
					{Id: "npm://dep-zzz:0.0.0", Name: "dep-zzz", Version: "0.0.0", PreferredLocation: loc("node_modules/zzz")},
					{Id: "npm://a-vuln:1.0.0", Name: "a-vuln", Version: "1.0.0", PreferredLocation: loc("node_modules/a")},
				},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ids, fixed, direct, impPaths, err := SplitComponents(tt.target, tt.impacted)
			require.NoError(t, err)
			assert.Equal(t, tt.wantPackageIds, ids, "package ids")
			assert.Equal(t, tt.wantFixedV, fixed, "fixed versions")
			assert.ElementsMatch(t, tt.wantDirect, direct, "direct components")
			assert.ElementsMatch(t, tt.wantImpactPaths, impPaths, "impact paths")
		})
	}
}

func TestEnrichSbomWithApplicability_AddsFileComponentAndAffect(t *testing.T) {
	libRef := "pkg:maven/com.example/lib@1.0"
	bom := &cyclonedx.BOM{
		Components: &[]cyclonedx.Component{{
			BOMRef: libRef, Type: cyclonedx.ComponentTypeLibrary, Name: "lib", Version: "1.0",
		}},
		Vulnerabilities: &[]cyclonedx.Vulnerability{{
			BOMRef: "CVE-2024-29371", ID: "CVE-2024-29371",
			Affects: &[]cyclonedx.Affects{{Ref: libRef}},
		}},
	}
	applicRun := sarifutils.CreateRunWithDummyResults(
		sarifutils.CreateResultWithLocations(
			"applic_CVE-2024-29371", "applic_CVE-2024-29371", "note",
			sarifutils.CreateLocation("src/Foo.java", 1, 0, 2, 0, "snippet"),
		),
	)
	require.NoError(t, EnrichSbomWithApplicability(bom, true, []*sarif.Run{applicRun}))
	fileRef := cdxutils.GetFileRef("src/Foo.java")
	assert.NotNil(t, cdxutils.SearchComponentByRef(bom.Components, fileRef))
	vuln := &(*bom.Vulnerabilities)[0]
	assert.True(t, cdxutils.HasImpactedAffects(*vuln, cyclonedx.Component{BOMRef: fileRef}))
}

const testTransitivePaths = `{"version": 1, "transitive_paths": [{"detected_vulnerable_call": {"package_type": "npm", "package_name": "anilibria-api-wrapper", "package_version": "1.1.0", "function": "getAnilibriaChanges"}, "transitive_path_to_vulnerable_function": [{"package_type": "npm", "package_name": "anilibria-api-wrapper", "package_version": "1.1.0", "function": "getAnilibriaChanges"}, {"package_type": "npm", "package_name": "axios", "package_version": "1.7.3", "function": "get"}]}]}`

func createDirectAndTransitiveApplicabilityRun(ruleId string) *sarif.Run {
	return sarifutils.CreateRunWithDummyResults(
		sarifutils.CreateResultWithLocations("The vulnerable function axios.get() is called", ruleId, "warning",
			sarifutils.CreateLocation("direct.js", 3, 11, 3, 25, "axios.get(url)"),
		),
		sarifutils.CreateResultWithProperties("A call to anilibria-api-wrapper.getAnilibriaChanges() transitively leads to the vulnerable function axios.get()", ruleId, "warning",
			map[string]string{sarifutils.TransitivePathsSarifPropertyKey: testTransitivePaths},
			sarifutils.CreateLocation("index.js", 8, 9, 8, 30, "getAnilibriaChanges()"),
		),
	)
}

func TestGetCveApplicabilityField_TransitivePaths(t *testing.T) {
	applicability := GetCveApplicabilityField("CVE-2024-39338", []*sarif.Run{createDirectAndTransitiveApplicabilityRun("applic_CVE-2024-39338")})
	require.NotNil(t, applicability)
	require.Len(t, applicability.Evidence, 2)
	assert.Equal(t, "direct.js", applicability.Evidence[0].File)
	assert.Empty(t, applicability.Evidence[0].TransitivePaths)
	assert.Equal(t, "index.js", applicability.Evidence[1].File)
	assert.Equal(t, testTransitivePaths, applicability.Evidence[1].TransitivePaths)
}

func caEvidenceProperties(vulnerability cyclonedx.Vulnerability) map[string]string {
	properties := map[string]string{}
	if vulnerability.Properties == nil {
		return properties
	}
	for _, property := range *vulnerability.Properties {
		if strings.HasPrefix(property.Name, "jfrog:contextual-analysis:evidence:") {
			properties[property.Name] = property.Value
		}
	}
	return properties
}

func createBomWithVulnerableLibrary(cve string) *cyclonedx.BOM {
	libRef := "pkg:npm/axios@1.7.3"
	return &cyclonedx.BOM{
		Components: &[]cyclonedx.Component{{
			BOMRef: libRef, Type: cyclonedx.ComponentTypeLibrary, Name: "axios", Version: "1.7.3",
		}},
		Vulnerabilities: &[]cyclonedx.Vulnerability{{
			BOMRef: cve, ID: cve,
			Affects: &[]cyclonedx.Affects{{Ref: libRef}},
		}},
	}
}

func TestEnrichSbomWithApplicability_TransitivePathsProperty(t *testing.T) {
	bom := createBomWithVulnerableLibrary("CVE-2024-39338")
	require.NoError(t, EnrichSbomWithApplicability(bom, true, []*sarif.Run{createDirectAndTransitiveApplicabilityRun("applic_CVE-2024-39338")}))

	directRef := cdxutils.GetFileRef("direct.js")
	transitiveRef := cdxutils.GetFileRef("index.js")
	assert.Equal(t, map[string]string{
		fmt.Sprintf(ApplicabilityEvidencePropertyTemplate, directRef, 3, 11, 3, 25):                   "axios.get(url)",
		fmt.Sprintf(ApplicabilityEvidenceReasonPropertyTemplate, directRef, 3, 11, 3, 25):             "The vulnerable function axios.get() is called",
		fmt.Sprintf(ApplicabilityEvidencePropertyTemplate, transitiveRef, 8, 9, 8, 30):                "getAnilibriaChanges()",
		fmt.Sprintf(ApplicabilityEvidenceReasonPropertyTemplate, transitiveRef, 8, 9, 8, 30):          "A call to anilibria-api-wrapper.getAnilibriaChanges() transitively leads to the vulnerable function axios.get()",
		fmt.Sprintf(ApplicabilityEvidenceTransitivePathsPropertyTemplate, transitiveRef, 8, 9, 8, 30): testTransitivePaths,
	}, caEvidenceProperties((*bom.Vulnerabilities)[0]))
}

func TestEnrichSbomWithApplicability_DirectEvidenceHasNoTransitivePathsProperty(t *testing.T) {
	bom := createBomWithVulnerableLibrary("CVE-2024-39338")
	applicRun := sarifutils.CreateRunWithDummyResults(
		sarifutils.CreateResultWithLocations("The vulnerable function axios.get() is called", "applic_CVE-2024-39338", "warning",
			sarifutils.CreateLocation("direct.js", 3, 11, 3, 25, "axios.get(url)"),
		),
	)
	require.NoError(t, EnrichSbomWithApplicability(bom, true, []*sarif.Run{applicRun}))

	directRef := cdxutils.GetFileRef("direct.js")
	assert.Equal(t, map[string]string{
		fmt.Sprintf(ApplicabilityEvidencePropertyTemplate, directRef, 3, 11, 3, 25):       "axios.get(url)",
		fmt.Sprintf(ApplicabilityEvidenceReasonPropertyTemplate, directRef, 3, 11, 3, 25): "The vulnerable function axios.get() is called",
	}, caEvidenceProperties((*bom.Vulnerabilities)[0]))
}

func TestForEachScaBomVulnerability(t *testing.T) {
	validComponent := cyclonedx.Component{
		BOMRef:     "pkg:golang/example@1.0.0",
		PackageURL: "pkg:golang/example@1.0.0",
		Type:       cyclonedx.ComponentTypeLibrary,
		Name:       "example",
		Version:    "1.0.0",
	}
	bomComponents := []cyclonedx.Component{validComponent}

	t.Run("no affects invokes handler once with nil component", func(t *testing.T) {
		bom := &cyclonedx.BOM{
			Components:      &bomComponents,
			Vulnerabilities: &[]cyclonedx.Vulnerability{{ID: "CVE-2024-0001", BOMRef: "vuln-no-affects"}},
		}
		var callCount int
		var lastComp *cyclonedx.Component
		err := ForEachScaBomVulnerability(ScanTarget{}, bom, false, nil,
			func(_ cyclonedx.Vulnerability, comp *cyclonedx.Component, _ *[]cyclonedx.AffectedVersions, _ *formats.Applicability, _ severityutils.Severity) error {
				callCount++
				lastComp = comp
				return nil
			})
		require.NoError(t, err)
		assert.Equal(t, 1, callCount)
		assert.Nil(t, lastComp)
	})

	t.Run("resolved affect invokes handler once with component", func(t *testing.T) {
		bom := &cyclonedx.BOM{
			Components: &bomComponents,
			Vulnerabilities: &[]cyclonedx.Vulnerability{{
				ID:     "CVE-2024-0002",
				BOMRef: "vuln-with-affect",
				Affects: &[]cyclonedx.Affects{{
					Ref: validComponent.BOMRef,
				}},
			}},
		}
		var callCount int
		err := ForEachScaBomVulnerability(ScanTarget{}, bom, false, nil,
			func(_ cyclonedx.Vulnerability, comp *cyclonedx.Component, _ *[]cyclonedx.AffectedVersions, _ *formats.Applicability, _ severityutils.Severity) error {
				callCount++
				require.NotNil(t, comp)
				assert.Equal(t, validComponent.BOMRef, comp.BOMRef)
				return nil
			})
		require.NoError(t, err)
		assert.Equal(t, 1, callCount)
	})

	t.Run("unresolved affect ref is skipped", func(t *testing.T) {
		bom := &cyclonedx.BOM{
			Components: &bomComponents,
			Vulnerabilities: &[]cyclonedx.Vulnerability{{
				ID:     "CVE-2024-0003",
				BOMRef: "vuln-mixed-affects",
				Affects: &[]cyclonedx.Affects{
					{Ref: "pkg:golang/missing@9.9.9"},
					{Ref: validComponent.BOMRef},
				},
			}},
		}
		var callCount int
		err := ForEachScaBomVulnerability(ScanTarget{}, bom, false, nil,
			func(_ cyclonedx.Vulnerability, comp *cyclonedx.Component, _ *[]cyclonedx.AffectedVersions, _ *formats.Applicability, _ severityutils.Severity) error {
				callCount++
				require.NotNil(t, comp)
				assert.Equal(t, validComponent.BOMRef, comp.BOMRef)
				return nil
			})
		require.NoError(t, err)
		assert.Equal(t, 1, callCount)
	})

	t.Run("only unresolved affects does not invoke handler", func(t *testing.T) {
		bom := &cyclonedx.BOM{
			Components: &bomComponents,
			Vulnerabilities: &[]cyclonedx.Vulnerability{{
				ID:     "CVE-2024-0004",
				BOMRef: "vuln-broken-affects",
				Affects: &[]cyclonedx.Affects{
					{Ref: "pkg:golang/missing-a@1.0.0"},
					{Ref: "pkg:golang/missing-b@2.0.0"},
				},
			}},
		}
		var callCount int
		err := ForEachScaBomVulnerability(ScanTarget{}, bom, false, nil,
			func(_ cyclonedx.Vulnerability, comp *cyclonedx.Component, _ *[]cyclonedx.AffectedVersions, _ *formats.Applicability, _ severityutils.Severity) error {
				callCount++
				return nil
			})
		require.NoError(t, err)
		assert.Equal(t, 0, callCount)
	})
}

func TestForEachScanGraphVulnerability_emptyImpactedPackages(t *testing.T) {
	vuln := services.Vulnerability{
		IssueId:    "XRAY-empty-comp",
		Severity:   "High",
		Cves:       []services.Cve{{Id: "CVE-2024-empty"}},
		Components: map[string]services.Component{},
	}
	var calls int
	var lastPkgId string
	err := ForEachScanGraphVulnerability(
		ScanTarget{Target: "."},
		[]string{},
		[]services.Vulnerability{vuln},
		false,
		nil,
		func(_ services.Vulnerability, _ []formats.CveRow, _ jasutils.ApplicabilityStatus, _ severityutils.Severity, impactedPackagesId string, _ []string, _ []formats.ComponentRow, _ [][]formats.ComponentRow) error {
			calls++
			lastPkgId = impactedPackagesId
			return nil
		},
	)
	require.NoError(t, err)
	assert.Equal(t, 1, calls)
	assert.Empty(t, lastPkgId)
}

func TestForEachLicense_emptyImpactedPackages(t *testing.T) {
	license := services.License{
		Key:        "GPL-3.0",
		Components: map[string]services.Component{},
	}
	var calls int
	err := ForEachLicense(
		ScanTarget{Target: "."},
		[]services.License{license},
		func(_ services.License, impactedPackagesId string, _ []formats.ComponentRow, _ [][]formats.ComponentRow) error {
			calls++
			assert.Empty(t, impactedPackagesId)
			return nil
		},
	)
	require.NoError(t, err)
	assert.Equal(t, 1, calls)
}
