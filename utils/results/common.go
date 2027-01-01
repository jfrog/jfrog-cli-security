package results

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/exp/maps"
	"golang.org/x/exp/slices"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/jfrog/gofrog/datastructures"
	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-cli-security/utils/formats"
	"github.com/jfrog/jfrog-cli-security/utils/formats/cdxutils"
	"github.com/jfrog/jfrog-cli-security/utils/formats/sarifutils"
	"github.com/jfrog/jfrog-cli-security/utils/jasutils"
	"github.com/jfrog/jfrog-cli-security/utils/severityutils"
	"github.com/jfrog/jfrog-cli-security/utils/techutils"
	"github.com/jfrog/jfrog-cli-security/utils/xray"
	"github.com/jfrog/jfrog-client-go/utils/log"
	"github.com/jfrog/jfrog-client-go/xray/services"
	xrayUtils "github.com/jfrog/jfrog-client-go/xray/services/utils"

	"github.com/owenrumney/go-sarif/v3/pkg/report/v210/sarif"
)

const (
	RootIndex                  = 0
	DirectDependencyIndex      = 1
	DirectDependencyPathLength = 2
	nodeModules                = "node_modules"

	// MaxUniqueAppearances defines the maximum number of times a dependency can appear in a dependency tree.
	MaxUniqueAppearances = 10

	// <FILE_REF>#L<START_LINE>C<START_COLUMN>-L<END_LINE>C<END_COLUMN>
	LocationIdTemplate = "%s#L%dC%d-L%dC%d"
	// Applicability properties for cdx
	ApplicabilityStatusPropertyName             = "jfrog:contextual-analysis:status"
	ApplicabilityEvidenceReasonPropertyTemplate = "jfrog:contextual-analysis:evidence:reason:" + LocationIdTemplate
	ApplicabilityEvidencePropertyTemplate       = "jfrog:contextual-analysis:evidence:" + LocationIdTemplate
	// The "extra:" form must not match Xray's evidence regex, so Xray versions that don't read it ignore it.
	ApplicabilityEvidenceTransitivePathsPropertyTemplate = "jfrog:contextual-analysis:evidence:extra:" + LocationIdTemplate + ":transitive-paths"
)

var (
	ErrResetConvertor    = fmt.Errorf("reset must be called before parsing new scan results metadata")
	ErrNoTargetConvertor = fmt.Errorf("ParseNewTargetResults must be called before starting to parse issues")
)

type ParseScanGraphVulnerabilityFunc func(vulnerability services.Vulnerability, cves []formats.CveRow, applicabilityStatus jasutils.ApplicabilityStatus, severity severityutils.Severity, impactedPackagesId string, fixedVersion []string, directComponents []formats.ComponentRow, impactPaths [][]formats.ComponentRow) error
type ParseLicenseFunc func(license services.License, impactedPackagesId string, directComponents []formats.ComponentRow, impactPaths [][]formats.ComponentRow) error
type ParseJasIssueFunc func(run *sarif.Run, rule *sarif.ReportingDescriptor, severity severityutils.Severity, result *sarif.Result, location *sarif.Location) error
type ParseSbomComponentFunc func(component cyclonedx.Component, relatedDependencies *cyclonedx.Dependency, relation cdxutils.ComponentRelation) error
type ParseBomScaVulnerabilityFunc func(vulnerability cyclonedx.Vulnerability, component *cyclonedx.Component, fixedVersion *[]cyclonedx.AffectedVersions, applicability *formats.Applicability, severity severityutils.Severity) error

// Allows to iterate over the provided SARIF runs and call the provided handler for each issue to process it.
func ForEachJasIssue(runs []*sarif.Run, entitledForJas bool, handler ParseJasIssueFunc) (err error) {
	if !entitledForJas || handler == nil {
		return
	}
	for _, run := range runs {
		for _, result := range run.Results {
			if result.Kind == "informational" {
				// The specified rule was evaluated and produced a purely informational result that does not indicate the presence of a problem
				log.Verbose(fmt.Sprintf("Skipping informational result with rule id: %s", sarifutils.GetResultRuleId(result)))
				continue
			}
			severity, e := severityutils.ParseSeverity(result.Level, true)
			if e != nil {
				err = errors.Join(err, e)
				continue
			}
			rule := sarifutils.GetRuleById(run, sarifutils.GetResultRuleId(result))
			if len(result.Locations) == 0 {
				// If there are no locations, the issue is not specific to a location, and we should handle it as a general issue.
				if e := handler(run, rule, severity, result, nil); e != nil {
					err = errors.Join(err, e)
					continue
				}
			} else {
				for _, location := range result.Locations {
					if e := handler(run, rule, severity, result, location); e != nil {
						err = errors.Join(err, e)
						continue
					}
				}
			}
		}
	}
	return
}

// ForEachScanGraphVulnerability allows to iterate over the provided SCA security vulnerabilities and call the provided handler for each impacted component/package with a vulnerability to process it.
func ForEachScanGraphVulnerability(target ScanTarget, descriptors []string, vulnerabilities []services.Vulnerability, entitledForJas bool, applicabilityRuns []*sarif.Run, handler ParseScanGraphVulnerabilityFunc) (err error) {
	if handler == nil {
		return
	}
	for _, vulnerability := range vulnerabilities {
		cves, applicabilityStatus := ConvertCvesWithApplicability(vulnerability.Cves, entitledForJas, applicabilityRuns, vulnerability.Components)
		severity, e := severityutils.ParseSeverity(vulnerability.Severity, false)
		if e != nil {
			err = errors.Join(err, e)
			continue
		}
		impactedPackagesIds, fixedVersions, directComponents, impactPaths, e := SplitComponents(GetBestScaEvidenceMatch(target, descriptors), vulnerability.Components)
		if e != nil {
			err = errors.Join(err, e)
			continue
		}
		if len(impactedPackagesIds) == 0 {
			// Vulnerability without any impacted packages, we pass an empty string as the impacted package ID
			if e := handler(vulnerability, cves, applicabilityStatus, severity, "", []string{}, []formats.ComponentRow{}, [][]formats.ComponentRow{}); e != nil {
				err = errors.Join(err, e)
				continue
			}
		}
		for compIndex := 0; compIndex < len(impactedPackagesIds); compIndex++ {
			if e := handler(vulnerability, cves, applicabilityStatus, severity, impactedPackagesIds[compIndex], fixedVersions[compIndex], directComponents[compIndex], impactPaths[compIndex]); e != nil {
				err = errors.Join(err, e)
				continue
			}
		}
	}
	return
}

// Get the best match for the scan target in the sca results
func GetBestScaEvidenceMatch(target ScanTarget, descriptors []string) string {
	// Get the one that it's directory is the prefix of the target and the shortest
	// This is for multi module projects where there are multiple sca results for the same target
	var bestMatch string
	for _, descriptor := range descriptors {
		if strings.HasPrefix(descriptor, target.Target) && (bestMatch == "" || len(descriptor) < len(bestMatch)) {
			bestMatch = descriptor
		}
	}
	if bestMatch != "" {
		// convert to relative path
		bestMatch = utils.GetRelativePath(bestMatch, target.Target)
	}
	return bestMatch
}

func ForEachScaBomVulnerability(_ ScanTarget, bom *cyclonedx.BOM, entitledForJas bool, applicabilityRuns []*sarif.Run, handler ParseBomScaVulnerabilityFunc) (err error) {
	if handler == nil || bom == nil || bom.Components == nil || bom.Vulnerabilities == nil {
		return nil
	}
	for _, vulnerability := range *bom.Vulnerabilities {
		severity := cdxRatingToSeverity(vulnerability.Ratings)
		// Check the CA status of the vulnerability
		var applicability *formats.Applicability
		if entitledForJas && len(applicabilityRuns) > 0 {
			applicability = GetCveApplicabilityField(vulnerability.BOMRef, applicabilityRuns)
		}
		if vulnerability.Affects == nil || len(*vulnerability.Affects) == 0 {
			// No affected components, pass nil as the affected component and the applicability
			if e := handler(vulnerability, nil, nil, applicability, severity); e != nil {
				err = errors.Join(err, e)
			}
			continue
		}
		// Get the related components for the vulnerability
		for _, affectedComponent := range *vulnerability.Affects {
			relatedComponent := cdxutils.SearchComponentByRef(bom.Components, affectedComponent.Ref)
			if relatedComponent == nil {
				log.Warn(fmt.Sprintf("Vulnerability %s references component BOMRef %s that was not found in the BOM; Skipping", vulnerability.BOMRef, affectedComponent.Ref))
				continue
			}
			if relatedComponent.Type != cyclonedx.ComponentTypeLibrary {
				log.Verbose(fmt.Sprintf("Vulnerability %s references component BOMRef %s that is not a library component (evidence); Skipping", vulnerability.BOMRef, affectedComponent.Ref))
				continue
			}
			if e := handler(vulnerability, relatedComponent, GetFixedVersions(affectedComponent), applicability, severity); e != nil {
				err = errors.Join(err, e)
				continue
			}
		}
	}
	return
}

func GetFixedVersions(affectedComponent cyclonedx.Affects) (fixedVersions *[]cyclonedx.AffectedVersions) {
	if affectedComponent.Range == nil {
		return
	}
	for _, affectedVersion := range *affectedComponent.Range {
		if affectedVersion.Status == cyclonedx.VulnerabilityStatusNotAffected {
			if fixedVersions == nil {
				fixedVersions = &[]cyclonedx.AffectedVersions{}
			}
			*fixedVersions = append(*fixedVersions, affectedVersion)
		}
	}
	return
}

func cdxRatingToSeverity(ratings *[]cyclonedx.VulnerabilityRating) (severity severityutils.Severity) {
	if ratings == nil || len(*ratings) == 0 {
		return severityutils.Unknown
	}
	// If Xray provided ratings, we use them to determine the severity.
	if xraySeverity := cdxutils.SearchRating(ratings, cyclonedx.ScoringMethodOther, &cyclonedx.Source{Name: utils.XrayToolName}); xraySeverity != nil {
		return severityutils.CycloneDxSeverityToSeverity(xraySeverity.Severity)
	}
	// Xray didn't provide severity, Get the highest severity rating
	severities := []severityutils.Severity{}
	for _, rating := range *ratings {
		severities = append(severities, severityutils.CycloneDxSeverityToSeverity(rating.Severity))
	}
	return severityutils.MostSevereSeverity(severities...)
}

// ForEachLicense allows to iterate over the provided licenses and call the provided handler for each component/package with a license to process it.
func ForEachLicense(target ScanTarget, licenses []services.License, handler ParseLicenseFunc) (err error) {
	if handler == nil {
		return
	}
	for _, license := range licenses {
		if license.Key == "Unknown" && len(license.Components) == 0 {
			// Skip licenses with key "Unknown" and no components
			log.Debug("Skipping license with key 'Unknown' and no components")
			continue
		}
		impactedPackagesIds, _, directComponents, impactPaths, e := SplitComponents(target.Target, license.Components)
		if err != nil {
			err = errors.Join(err, e)
			continue
		}
		if len(impactedPackagesIds) == 0 {
			// License without any impacted packages, we pass an empty string as the impacted package ID
			if e := handler(license, "", []formats.ComponentRow{}, [][]formats.ComponentRow{}); e != nil {
				err = errors.Join(err, e)
				continue
			}
		}
		for compIndex := range impactedPackagesIds {
			if e := handler(license, impactedPackagesIds[compIndex], directComponents[compIndex], impactPaths[compIndex]); e != nil {
				err = errors.Join(err, e)
				continue
			}
		}
	}
	return
}

// ForEachSbomComponent allows to iterate over the provided CycloneDX SBOM components and call the provided handler for each component to process it.
func ForEachSbomComponent(bom *cyclonedx.BOM, handler ParseSbomComponentFunc) (err error) {
	if handler == nil || bom == nil || bom.Components == nil {
		return
	}
	bomIndex := cdxutils.NewBOMIndex(bom, true)
	for _, component := range *bom.Components {
		if e := handler(component, cdxutils.SearchDependencyEntry(bom.Dependencies, component.BOMRef), bomIndex.GetComponentRelation(component.BOMRef)); e != nil {
			err = errors.Join(err, e)
			continue
		}
	}
	return
}

func SplitComponents(target string, impactedPackages map[string]services.Component) (impactedPackagesIds []string, fixedVersions [][]string, directComponents [][]formats.ComponentRow, impactPaths [][][]formats.ComponentRow, err error) {
	if len(impactedPackages) == 0 {
		log.Warn(fmt.Sprintf("Failed while parsing the response from Xray: components map is empty for target '%s'", target))
	}
	impactedKeys := maps.Keys(impactedPackages)
	slices.Sort(impactedKeys)
	for _, currCompId := range impactedKeys {
		currComp := impactedPackages[currCompId]
		impactedPackagesIds = append(impactedPackagesIds, currCompId)
		fixedVersions = append(fixedVersions, currComp.FixedVersions)
		currDirectComponents, currImpactPaths := getDirectComponentsAndImpactPaths(target, currComp.ImpactPaths)
		directComponents = append(directComponents, currDirectComponents)
		impactPaths = append(impactPaths, currImpactPaths)
	}
	return
}

// Gets a slice of the direct dependencies or packages of the scanned component, that depends on the vulnerable package, and converts the impact paths.
func getDirectComponentsAndImpactPaths(target string, impactPaths [][]services.ImpactPathNode) (components []formats.ComponentRow, impactPathsRows [][]formats.ComponentRow) {
	componentsMap := make(map[string]formats.ComponentRow)
	type directImpactPath struct {
		directId string
		rows     []formats.ComponentRow
	}
	var perPath []directImpactPath

	// The first node in the impact path is the scanned component itself. The second one is the direct dependency.
	impactPathLevel := 1
	for _, impactPath := range impactPaths {
		impactPathIndex := impactPathLevel
		if len(impactPath) <= impactPathLevel {
			impactPathIndex = len(impactPath) - 1
		}
		componentId := impactPath[impactPathIndex].ComponentId
		if _, exist := componentsMap[componentId]; !exist {
			compName, compVersion, _ := techutils.SplitComponentIdRaw(componentId)
			componentsMap[componentId] = formats.ComponentRow{
				Id:                componentId,
				Name:              compName,
				Version:           compVersion,
				PreferredLocation: getComponentLocation(impactPath[impactPathIndex].FullPath, target),
			}
		}

		// Convert the impact path
		var compImpactPathRows []formats.ComponentRow
		for _, pathNode := range impactPath {
			nodeCompName, nodeCompVersion, _ := techutils.SplitComponentIdRaw(pathNode.ComponentId)
			compImpactPathRows = append(compImpactPathRows, formats.ComponentRow{
				Id:                pathNode.ComponentId,
				Name:              nodeCompName,
				Version:           nodeCompVersion,
				PreferredLocation: getComponentLocation(pathNode.FullPath),
			})
		}
		perPath = append(perPath, directImpactPath{directId: componentId, rows: compImpactPathRows})
	}

	keys := maps.Keys(componentsMap)
	slices.Sort(keys)
	for _, k := range keys {
		components = append(components, componentsMap[k])
	}
	sort.SliceStable(perPath, func(i, j int) bool { return perPath[i].directId < perPath[j].directId })
	for _, p := range perPath {
		impactPathsRows = append(impactPathsRows, p.rows)
	}
	return
}

func BuildImpactPath(affectedComponent cyclonedx.Component, bomIndex *cdxutils.BOMIndex) (impactPathsRows [][]formats.ComponentRow) {
	log.Verbose("Building impact paths for component:", affectedComponent.Name, affectedComponent.Version)
	if isSnippetComponent(affectedComponent) {
		log.Debug("Component is a snippet with sub-components, building impact paths for sub-components")
		return buildSnippetImpactPaths(affectedComponent)
	}
	log.Verbose("Component is a regular component, building impact paths for parent components")
	componentAppearances := map[string]int8{}
	return buildComponentParentsImpactPaths(affectedComponent, componentAppearances, bomIndex)
}

func isSnippetComponent(component cyclonedx.Component) bool {
	return component.Version == "snippet" && component.Components != nil
}

func buildSnippetImpactPaths(component cyclonedx.Component) (impactPaths [][]formats.ComponentRow) {
	if component.Components == nil {
		log.Warn(fmt.Sprintf("Snippet component %s has no sub components", component.BOMRef))
		return
	}
	for _, subComp := range *component.Components {
		impactPaths = append(impactPaths, []formats.ComponentRow{
			{
				Id:        component.BOMRef,
				Name:      component.Name,
				Version:   component.Version,
				Evidences: CdxEvidencesToLocations(component, getExternalReferencesUrls(component)...),
			},
			{
				Id:        subComp.BOMRef,
				Name:      subComp.Name,
				Version:   subComp.Version,
				Evidences: CdxEvidencesToLocations(subComp, getExternalReferencesUrls(subComp)...),
			},
		})
	}
	return impactPaths
}

func buildComponentParentsImpactPaths(component cyclonedx.Component, componentAppearances map[string]int8, bomIndex *cdxutils.BOMIndex) (impactPaths [][]formats.ComponentRow) {
	for _, parent := range bomIndex.GetParents(component.BOMRef) {
		impactPath := buildParentImpactPathForComponent(*parent, componentAppearances, bomIndex)
		// Add the affected component at the end of the impact path
		impactPath = append(impactPath, formats.ComponentRow{
			Id:        component.BOMRef,
			Name:      component.Name,
			Version:   component.Version,
			Evidences: CdxEvidencesToLocations(component),
		})
		impactPaths = append(impactPaths, impactPath)
	}
	return impactPaths
}

func buildParentImpactPathForComponent(component cyclonedx.Component, componentAppearances map[string]int8, bomIndex *cdxutils.BOMIndex) (impactPath []formats.ComponentRow) {
	impactPath = createImpactPathsForComponent(component, componentAppearances)
	for _, parent := range bomIndex.GetParents(component.BOMRef) {
		if componentAppearances[parent.BOMRef] > xray.MaxUniqueAppearances || parent.BOMRef == component.BOMRef {
			// If the parent is the same as the affected component, we skip it (cyclic dependencies).
			// If the component has already appeared too many times, skip it to avoid stack overflow.
			continue
		}
		parentImpactPath := buildParentImpactPathForComponent(*parent, componentAppearances, bomIndex)
		if len(parentImpactPath) > 0 {
			impactPath = append(parentImpactPath, impactPath...)
		}
	}
	return
}

func createImpactPathsForComponent(component cyclonedx.Component, componentAppearances map[string]int8) (impactPath []formats.ComponentRow) {
	componentAppearances[component.BOMRef]++
	impactPath = []formats.ComponentRow{
		{
			Id:        component.BOMRef,
			Name:      component.Name,
			Version:   component.Version,
			Evidences: CdxEvidencesToLocations(component),
		},
	}
	return
}

func getComponentLocation(pathsByPriority ...string) *formats.Location {
	for _, path := range pathsByPriority {
		if path != "" {
			return &formats.Location{File: path}
		}
	}
	return nil
}

func GetIssueIdentifier(cvesRow []formats.CveRow, issueId string, delimiter string) string {
	var cvesBuilder strings.Builder
	for i, cve := range cvesRow {
		if i > 0 {
			cvesBuilder.WriteString(delimiter)
		}
		cvesBuilder.WriteString(cve.Id)
	}
	identifier := cvesBuilder.String()
	if identifier == "" {
		identifier = issueId
	}
	return identifier
}

func ConvertCvesWithApplicability(cves []services.Cve, entitledForJas bool, applicabilityRuns []*sarif.Run, components map[string]services.Component) (convertedCves []formats.CveRow, applicabilityStatus jasutils.ApplicabilityStatus) {
	convertedCves = convertCves(cves)
	for i := range convertedCves {
		convertedCves[i].Applicability = GetCveApplicabilityFieldAndFilterDisqualify(convertedCves[i].Id, applicabilityRuns, components)
	}
	applicabilityStatus = GetApplicableCveStatus(entitledForJas, applicabilityRuns, convertedCves)
	return
}

func convertCves(cves []services.Cve) []formats.CveRow {
	var cveRows []formats.CveRow
	for _, cveObj := range cves {
		cveRows = append(cveRows, formats.CveRow{
			Id:           cveObj.Id,
			CvssV2:       cveObj.CvssV2Score,
			CvssV2Vector: cveObj.CvssV2Vector,
			CvssV3:       cveObj.CvssV3Score,
			CvssV3Vector: cveObj.CvssV3Vector,
			Cwe:          cveObj.Cwe,
		})
	}
	return cveRows
}

// FindMaxCVEScore returns the maximum CVSS score of the given CVEs or score based on severity and applicability status if not exists.
func FindMaxCVEScore(severity severityutils.Severity, applicabilityStatus jasutils.ApplicabilityStatus, cves []formats.CveRow) (string, error) {
	if len(cves) == 0 {
		return fmt.Sprintf("%.1f", severityutils.GetSeverityScore(severity, applicabilityStatus)), nil
	}
	maxCve := severityutils.MinCveScore
	for _, cve := range cves {
		cveScore, err := GetCveScore(severity, applicabilityStatus, cve)
		if err != nil {
			return "", err
		}
		if cveScore > maxCve {
			maxCve = cveScore
		}
		// if found maximum possible cve score, no need to keep iterating
		if maxCve == severityutils.MaxCveScore {
			break
		}
	}
	return fmt.Sprintf("%.1f", maxCve), nil
}

// GetCveScore returns the CVSS score of the given CVE or score based on severity and applicability status if not exists.
func GetCveScore(severity severityutils.Severity, applicabilityStatus jasutils.ApplicabilityStatus, cve formats.CveRow) (float32, error) {
	if cve.CvssV3 == "" {
		return severityutils.GetSeverityScore(severity, applicabilityStatus), nil
	}
	score, err := strconv.ParseFloat(cve.CvssV3, 32)
	return float32(score), err
}

// AppendUniqueImpactPathsForMultipleRoots appends the source impact path to the target impact path while avoiding duplicates.
// Specifically, it is designed for handling multiple root projects, such as Maven or Gradle, by comparing each pair of paths and identifying the path that is closest to the direct dependency.
func AppendUniqueImpactPathsForMultipleRoots(target [][]services.ImpactPathNode, source [][]services.ImpactPathNode) [][]services.ImpactPathNode {
	for targetPathIndex, targetPath := range target {
		for sourcePathIndex, sourcePath := range source {
			var subset []services.ImpactPathNode
			if len(sourcePath) <= len(targetPath) {
				subset = isImpactPathIsSubset(targetPath, sourcePath)
				if len(subset) != 0 {
					target[targetPathIndex] = subset
				}
			} else {
				subset = isImpactPathIsSubset(sourcePath, targetPath)
				if len(subset) != 0 {
					source[sourcePathIndex] = subset
				}
			}
		}
	}

	return AppendUniqueImpactPaths(target, source, false)
}

// isImpactPathIsSubset checks if targetPath is a subset of sourcePath, and returns the subset if exists
func isImpactPathIsSubset(target []services.ImpactPathNode, source []services.ImpactPathNode) []services.ImpactPathNode {
	var subsetImpactPath []services.ImpactPathNode
	impactPathNodesMap := make(map[string]bool)
	for _, node := range target {
		impactPathNodesMap[node.ComponentId] = true
	}

	for _, node := range source {
		if impactPathNodesMap[node.ComponentId] {
			subsetImpactPath = append(subsetImpactPath, node)
		}
	}

	if len(subsetImpactPath) == len(target) || len(subsetImpactPath) == len(source) {
		return subsetImpactPath
	}
	return []services.ImpactPathNode{}
}

// appendImpactPathsWithoutDuplicates appends the elements of a source [][]ImpactPathNode struct to a target [][]ImpactPathNode, without adding any duplicate elements.
// This implementation uses the ComponentId field of the ImpactPathNode struct to check for duplicates, as it is guaranteed to be unique.
func AppendUniqueImpactPaths(target [][]services.ImpactPathNode, source [][]services.ImpactPathNode, multipleRoots bool) [][]services.ImpactPathNode {
	if multipleRoots {
		return AppendUniqueImpactPathsForMultipleRoots(target, source)
	}
	impactPathMap := make(map[string][]services.ImpactPathNode)
	for _, path := range target {
		// The first node component id is the key and the value is the whole path
		key := getImpactPathKey(path)
		impactPathMap[key] = path
	}

	for _, path := range source {
		key := getImpactPathKey(path)
		if _, exists := impactPathMap[key]; !exists {
			impactPathMap[key] = path
			target = append(target, path)
		}
	}
	return target
}

// getImpactPathKey return a key that is used as a key to identify and deduplicate impact paths.
// If an impact path length is equal to directDependencyPathLength, then the direct dependency is the key, and it's in the directDependencyIndex place.
func getImpactPathKey(path []services.ImpactPathNode) string {
	key := path[RootIndex].ComponentId
	if len(path) == DirectDependencyPathLength {
		key = path[DirectDependencyIndex].ComponentId
	}
	return key
}

func GetCveApplicabilityField(cveId string, applicabilityScanResults []*sarif.Run) *formats.Applicability {
	if len(applicabilityScanResults) == 0 {
		return nil
	}
	applicability := formats.Applicability{}
	var applicabilityStatuses []jasutils.ApplicabilityStatus
	for _, applicabilityRun := range applicabilityScanResults {
		// Get applicability information from the rule
		if rule := sarifutils.GetRuleById(applicabilityRun, jasutils.CveToApplicabilityRuleId(cveId)); rule != nil {
			applicability.ScannerDescription = sarifutils.GetRuleFullDescription(rule)
			applicability.UndeterminedReason = sarifutils.GetRuleUndeterminedReason(rule)
			if status := getApplicabilityStatusFromRule(rule); status != jasutils.NotScanned {
				applicabilityStatuses = append(applicabilityStatuses, status)
			}
		}
		// Get applicability evidence from the results
		for _, result := range sarifutils.GetResultsByRuleId(jasutils.CveToApplicabilityRuleId(cveId), applicabilityRun) {
			for _, location := range result.Locations {
				if evidence := getEvidence(result, location, applicabilityRun.Invocations...); evidence != nil {
					applicability.Evidence = append(applicability.Evidence, *evidence)
				}
			}
		}
	}
	// Calculate final applicability status
	applicability.Status = GetFinalApplicabilityStatus(true, applicabilityStatuses).String()
	return &applicability
}

func GetCveApplicabilityFieldAndFilterDisqualify(cveId string, applicabilityScanResults []*sarif.Run, components map[string]services.Component) (applicability *formats.Applicability) {
	if applicability = GetCveApplicabilityField(cveId, applicabilityScanResults); applicability == nil || len(applicability.Evidence) == 0 {
		// nothing more to do
		return
	}
	// Filter out evidences that are disqualified
	filteredEvidence := make([]formats.Evidence, 0, len(applicability.Evidence))
	for _, evidence := range applicability.Evidence {
		fileName := evidence.File
		if fileName == "" || !shouldDisqualifyEvidence(components, filepath.Clean(fileName)) {
			// If the file name is empty, we cannot determine if it should be disqualified
			// If the evidence is not disqualified, keep it
			filteredEvidence = append(filteredEvidence, evidence)
		}
	}
	applicability.Evidence = filteredEvidence
	return
}

func getEvidence(result *sarif.Result, location *sarif.Location, invocations ...*sarif.Invocation) *formats.Evidence {
	return &formats.Evidence{
		Location: formats.Location{
			File:        sarifutils.GetRelativeLocationFileName(location, invocations),
			StartLine:   sarifutils.GetLocationStartLine(location),
			StartColumn: sarifutils.GetLocationStartColumn(location),
			EndLine:     sarifutils.GetLocationEndLine(location),
			EndColumn:   sarifutils.GetLocationEndColumn(location),
			Snippet:     sarifutils.GetLocationSnippetText(location),
		},
		Reason:          sarifutils.GetResultMsgText(result),
		TransitivePaths: sarifutils.GetResultPropertyTransitivePaths(result),
	}
}

func GetApplicableCveStatus(entitledForJas bool, applicabilityScanResults []*sarif.Run, cves []formats.CveRow) jasutils.ApplicabilityStatus {
	if !entitledForJas || len(applicabilityScanResults) == 0 {
		return jasutils.NotScanned
	}
	var applicableStatuses []jasutils.ApplicabilityStatus
	for _, cve := range cves {
		if cve.Applicability != nil {
			applicableStatuses = append(applicableStatuses, jasutils.ApplicabilityStatus(cve.Applicability.Status))
		}
	}
	return GetFinalApplicabilityStatus(true, applicableStatuses)
}

func getApplicabilityStatusFromRule(rule *sarif.ReportingDescriptor) jasutils.ApplicabilityStatus {
	if rule != nil && rule.Properties != nil && rule.Properties.Properties[jasutils.ApplicabilitySarifPropertyKey] != nil {
		status, ok := rule.Properties.Properties[jasutils.ApplicabilitySarifPropertyKey].(string)
		if !ok {
			log.Debug(fmt.Sprintf("Failed to get applicability status from rule properties for rule_id %s", sarifutils.GetRuleId(rule)))
		}
		switch strings.ToLower(status) {
		case "not_covered":
			return jasutils.NotCovered
		case "undetermined":
			return jasutils.ApplicabilityUndetermined
		case "not_applicable":
			return jasutils.NotApplicable
		case "applicable":
			return jasutils.Applicable
		case "missing_context":
			return jasutils.MissingContext
		}
	}
	return jasutils.NotScanned
}

func GetDependencyId(depName, version string) string {
	if version == "" {
		return depName
	}
	return fmt.Sprintf("%s:%s", depName, version)
}

// GetScaIssueId builds a stable identifier for SCA issues in output formats.
// When depName and depVersion are empty (component-less issues), both are normalized to "unknown"
// so SARIF rule IDs remain deterministic.
func GetScaIssueId(depName, version, issueId string) string {
	if depName == "" && version == "" {
		depName = "unknown"
		version = "unknown"
	}
	return fmt.Sprintf("%s_%s_%s", issueId, depName, version)
}

// replaces underscore with dash
func IdToName(input string) string {
	return strings.Join(strings.Split(input, "_"), "-")
}

// GetUniqueKey returns a unique string key of format "vulnerableDependency:vulnerableVersion:xrayID:fixVersionExist"
func GetUniqueKey(vulnerableDependency, vulnerableVersion, xrayID string, fixVersionExist bool) string {
	return strings.Join([]string{vulnerableDependency, vulnerableVersion, xrayID, strconv.FormatBool(fixVersionExist)}, ":")
}

// Relevant only when "third-party-contextual-analysis" flag is on,
// which mean we scan the environment folders as well (node_modules for example...)
// When a certain package is reported applicable, and the evidence found
// is inside the source code of the same package, we should disqualify it.
//
// For example,
// Cve applicability was found inside the 'mquery' package.
// filePath = myProject/node_modules/mquery/badCode.js , disqualify = True.
// Disqualify the above evidence, as the reported applicability is used inside its own package.
//
// filePath = myProject/node_modules/mpath/badCode.js  , disqualify = False.
// Found use of a badCode inside the node_modules from a different package, report applicable.
func shouldDisqualifyEvidence(components map[string]services.Component, evidenceFilePath string) (disqualify bool) {
	for key := range components {
		if !strings.HasPrefix(key, techutils.Npm.GetXrayPackageTypeId()) {
			return
		}
		dependencyName, _, _ := techutils.SplitComponentIdRaw(key)
		// Check both Unix & Windows paths.
		if strings.Contains(evidenceFilePath, nodeModules+"/"+dependencyName) || strings.Contains(evidenceFilePath, filepath.Join(nodeModules, dependencyName)) {
			return true
		}
	}
	return
}

// If we don't get any statues (not scanned are ignored) it means the applicability -> scanner didn't run = not scanned, scanner run = not covered
// If only one status -> final value is that status
// Else If at least one status is applicable -> final value is applicable
// Else if at least one status is undetermined -> final value is undetermined
// Else if at least one status is missing context -> final value is missing context
// Else if all statuses are not applicable -> final value is not applicable
// Else (at least one status is not covered) -> final value is not covered
func GetFinalApplicabilityStatus(hasContextualAnalysisRun bool, applicabilityStatuses []jasutils.ApplicabilityStatus) jasutils.ApplicabilityStatus {
	actualStatuses := []jasutils.ApplicabilityStatus{}
	for _, status := range applicabilityStatuses {
		if status != jasutils.NotScanned {
			actualStatuses = append(actualStatuses, status)
		}
	}
	if len(actualStatuses) == 0 {
		if hasContextualAnalysisRun {
			// Run exists but no statuses found
			return jasutils.NotCovered
		}
		// No runs so not scanned
		return jasutils.NotScanned
	}
	if len(actualStatuses) == 1 {
		// Only one status so return it directly
		return actualStatuses[0]
	}
	foundUndetermined := false
	foundMissingContext := false
	allNotApplicable := true
	for _, status := range actualStatuses {
		if status == jasutils.Applicable {
			// Has at least one applicable status
			return jasutils.Applicable
		}
		foundUndetermined = foundUndetermined || (status == jasutils.ApplicabilityUndetermined)
		foundMissingContext = foundMissingContext || (status == jasutils.MissingContext)
		allNotApplicable = allNotApplicable && (status == jasutils.NotApplicable)
	}
	if foundUndetermined {
		// Has at least one undetermined status and no applicable status
		return jasutils.ApplicabilityUndetermined
	}
	if foundMissingContext {
		// Has at least one missing context status and no applicable or undetermined status
		return jasutils.MissingContext
	}
	if allNotApplicable {
		// All statuses are not applicable
		return jasutils.NotApplicable
	}
	// At least one status is not covered (and no applicable, undetermined or missing context and not all are not applicable)
	return jasutils.NotCovered
}

func GetJasResultApplicability(result *sarif.Result) *formats.Applicability {
	status := sarifutils.GetResultPropertyTokenValidation(result)
	statusDescription := sarifutils.GetResultPropertyMetadata(result)
	if status == "" && statusDescription == "" {
		return nil
	}
	return &formats.Applicability{Status: status, ScannerDescription: statusDescription}
}

func ConvertPolicesToString(policies []services.Policy) []string {
	var policiesStr []string
	for _, policy := range policies {
		policiesStr = append(policiesStr, policy.Policy)
	}
	return policiesStr
}

func CollectRuns(runs ...[]*sarif.Run) []*sarif.Run {
	flat := []*sarif.Run{}
	for _, runSlice := range runs {
		flat = append(flat, runSlice...)
	}
	return flat
}

// GetIssueTechnology resolves the most specific technology for an issue from the scan response,
// detected target technologies, and the impacted component package type.
func GetIssueTechnology(responseTechnology string, targetTechnologies []techutils.Technology, componentPackageType string) techutils.Technology {
	return techutils.ResolveIssueTechnology(responseTechnology, targetTechnologies, componentPackageType)
}

// This function gets a list of xray scan responses that contain direct and indirect vulnerabilities and returns separate
// lists of the direct and indirect CVEs
func ExtractCvesFromScanResponse(xrayScanResults []services.ScanResponse, directDependencies []string) (directCves []string, indirectCves []string) {
	directCvesSet := datastructures.MakeSet[string]()
	indirectCvesSet := datastructures.MakeSet[string]()
	for _, scanResult := range xrayScanResults {
		for _, vulnerability := range scanResult.Vulnerabilities {
			if isDirectComponents(maps.Keys(vulnerability.Components), directDependencies) {
				addCvesToSet(vulnerability.Cves, directCvesSet)
			} else {
				addCvesToSet(vulnerability.Cves, indirectCvesSet)
			}
		}
		for _, violation := range scanResult.Violations {
			if isDirectComponents(maps.Keys(violation.Components), directDependencies) {
				addCvesToSet(violation.Cves, directCvesSet)
			} else {
				addCvesToSet(violation.Cves, indirectCvesSet)
			}
		}
	}

	return directCvesSet.ToSlice(), indirectCvesSet.ToSlice()
}

func ExtractCdxDependenciesCves(bom *cyclonedx.BOM) (directCves []string, indirectCves []string) {
	if bom == nil || bom.Components == nil || bom.Vulnerabilities == nil {
		return
	}
	directCvesSet := datastructures.MakeSet[string]()
	indirectCvesSet := datastructures.MakeSet[string]()
	bomIndex := cdxutils.NewBOMIndex(bom, true)
	for _, vulnerability := range *bom.Vulnerabilities {
		if vulnerability.Affects == nil || len(*vulnerability.Affects) == 0 {
			// No affected components, skip this vulnerability
			continue
		}
		for _, affectedComponent := range *vulnerability.Affects {
			relation := bomIndex.GetComponentRelation(affectedComponent.Ref)
			if relation == cdxutils.TransitiveRelation {
				indirectCvesSet.Add(vulnerability.BOMRef)
				continue
			}
			// All other relations are considered direct
			directCvesSet.Add(vulnerability.BOMRef)
			if relation == cdxutils.DirectRelation && bomIndex.HasNonRootParent(affectedComponent.Ref) {
				// A direct dependency that is also pulled in by another dependency is reachable through both routes,
				// so it must be checked as indirect too (Applicable if either route is).
				indirectCvesSet.Add(vulnerability.BOMRef)
			}
		}
	}
	return directCvesSet.ToSlice(), indirectCvesSet.ToSlice()
}

func isDirectComponents(components []string, directDependencies []string) bool {
	for _, component := range components {
		if slices.Contains(directDependencies, component) {
			return true
		}
	}
	return false
}

func addCvesToSet(cves []services.Cve, set *datastructures.Set[string]) {
	for _, cve := range cves {
		if cve.Id != "" {
			set.Add(cve.Id)
		}
	}
}

func GetTargetDirectDependencies(targetResult *TargetResults, flatTree, convertToXrayCompId bool) (slice []string) {
	slice = []string{}
	if targetResult.ScaResults == nil || targetResult.ScaResults.Sbom == nil || targetResult.ScaResults.Sbom.Components == nil || targetResult.ScaResults.Sbom.Dependencies == nil {
		return
	}
	if flatTree {
		// If the flat tree is requested, we will use the flat tree of the SBOM
		if root := BomToFlatTree(targetResult.ScaResults.Sbom, convertToXrayCompId); root != nil {
			for _, component := range root.Nodes {
				if component != nil && component.Id != "" {
					// Add the component ID to the slice
					slice = append(slice, component.Id)
				}
			}
		}
		return
	}
	// Translate refs to IDs
	directIdsSet := datastructures.MakeSet[string]()
	for _, root := range cdxutils.GetRootDependenciesEntries(targetResult.ScaResults.Sbom, true) {
		if root.Dependencies == nil || len(*root.Dependencies) == 0 {
			continue
		}
		// Collect the IDs of the direct dependencies
		for _, directDepRef := range *root.Dependencies {
			if component := cdxutils.SearchComponentByRef(targetResult.ScaResults.Sbom.Components, directDepRef); component != nil {
				directIdsSet.Add(techutils.PurlToXrayComponentId(component.PackageURL))
			}
		}
	}
	return directIdsSet.ToSlice()
}

// func extract

func SearchTargetResultsByRelativePath(relativeTarget string, resultsToCompare *SecurityCommandResults, technologies ...techutils.Technology) (targetResults *TargetResults) {
	if resultsToCompare == nil || len(resultsToCompare.Targets) == 0 {
		log.Debug(fmt.Sprintf("No targets to compare in results for target '%s'", relativeTarget))
		return
	}
	// Results to compare could be a results from the same path or a relative path
	sourceBasePath := resultsToCompare.GetCommonParentPath()
	var best *TargetResults
	log.Debug(fmt.Sprintf("Searching for target '%s' with technology '%s' in results with base path '%s'", relativeTarget, techutils.ToFormalString(technologies), sourceBasePath))
	defer func() {
		if best == nil {
			log.Debug("No target found")
		} else {
			log.Debug(fmt.Sprintf("Found target %s", best.String()))
		}
	}()
	for _, potential := range resultsToCompare.Targets {
		relative := utils.GetRelativePath(potential.Target, sourceBasePath)
		log.Debug(fmt.Sprintf("Comparing target %s, relative: '%s'", potential.String(), relative))
		if len(technologies) > 0 && !utils.ElementsEqual(potential.Technologies, technologies) {
			// If the technology is not the same, skip the comparison
			// When project evolves and new technologies are added, not supporting the new technology on the first change.
			continue
		}
		if relativeTarget == potential.Target {
			// If the target is exactly the same, return it
			best = potential
			break
		}
		// Check if the target is a relative path of the source base path
		if relativeTarget == relative {
			// Check if this is the best match so far
			if best == nil || len(best.Target) > len(potential.Target) {
				best = potential
			}
		}
	}
	return best
}

func DepsTreeToSbom(trees ...*xrayUtils.GraphNode) (components *[]cyclonedx.Component, dependencies *[]cyclonedx.Dependency) {
	// Distinct occurrences of the same component can have different children.
	// Visit each node object; AppendComponents and AppendDependencies merge by ref.
	parsed := datastructures.MakeSet[*xrayUtils.GraphNode]()
	bom := cyclonedx.NewBOM()
	bom.Components = &[]cyclonedx.Component{}
	bom.Dependencies = &[]cyclonedx.Dependency{}
	for _, root := range trees {
		rootComponents, rootDependencies := getDataFromNode(root, parsed)
		cdxutils.AppendComponents(bom, rootComponents)
		cdxutils.AppendDependencies(bom, rootDependencies)
	}
	if len(*bom.Components) == 0 {
		bom.Components = nil
	}
	if len(*bom.Dependencies) == 0 {
		bom.Dependencies = nil
	}
	return bom.Components, bom.Dependencies
}

func getDataFromNode(node *xrayUtils.GraphNode, parsed *datastructures.Set[*xrayUtils.GraphNode]) (*[]cyclonedx.Component, *[]cyclonedx.Dependency) {
	bom := cyclonedx.NewBOM()
	bom.Components = &[]cyclonedx.Component{}
	bom.Dependencies = &[]cyclonedx.Dependency{}
	if parsed.Exists(node) {
		// This exact node was already traversed (including shared subgraphs and cycles).
		return bom.Components, bom.Dependencies
	}
	parsed.Add(node)
	// Create a new component and add it to the sbom
	*bom.Components = append(*bom.Components, CreateScaComponentFromXrayCompId(node.Id))
	if len(node.Nodes) > 0 {
		// Create a matching dependency entry describing the direct dependencies
		*bom.Dependencies = append(*bom.Dependencies, cyclonedx.Dependency{
			Ref:          techutils.XrayComponentIdToCdxComponentRef(node.Id),
			Dependencies: getNodeDirectDependencies(node),
		})
	}
	// Go through the dependencies and add them to the sbom
	for _, dependencyNode := range node.Nodes {
		nodeComponents, nodeDependencies := getDataFromNode(dependencyNode, parsed)
		cdxutils.AppendComponents(bom, nodeComponents)
		cdxutils.AppendDependencies(bom, nodeDependencies)
	}
	return bom.Components, bom.Dependencies
}

func getNodeDirectDependencies(node *xrayUtils.GraphNode) (dependencies *[]string) {
	depSet := datastructures.MakeSet[string]()
	for _, dep := range node.Nodes {
		depSet.Add(techutils.XrayComponentIdToCdxComponentRef(dep.Id))
	}
	dependencies = &[]string{}
	*dependencies = depSet.ToSlice()
	slices.Sort(*dependencies)
	return
}

func CreateScaComponentFromXrayCompId(xrayImpactedPackageId string, properties ...cyclonedx.Property) (component cyclonedx.Component) {
	compName, compVersion, compType := techutils.SplitComponentIdRaw(xrayImpactedPackageId)
	component = cyclonedx.Component{
		BOMRef:     techutils.XrayComponentIdToCdxComponentRef(xrayImpactedPackageId),
		Type:       cyclonedx.ComponentTypeLibrary,
		Name:       compName,
		Version:    compVersion,
		PackageURL: techutils.ToPackageUrl(compName, compVersion, techutils.XrayPackageTypeToCdxPackageType(compType)),
	}
	component.Properties = cdxutils.AppendProperties(component.Properties, properties...)
	return
}

// If pretty is true, return the formal technology name, otherwise return the cdx component type.
// targetTechnologies is used to disambiguate broad types (pypi, gav, npm) when pretty is true.
func FormalTechOrCdxCompType(cdxCompType string, pretty bool, targetTechnologies ...techutils.Technology) string {
	if !pretty {
		return cdxCompType
	}
	tech := techutils.CdxPackageTypeToTechnology(cdxCompType)
	if tech != techutils.NoTech {
		return tech.ToFormal()
	}
	if resolved := GetIssueTechnology("", targetTechnologies, cdxCompType); resolved != techutils.NoTech {
		return resolved.ToFormal()
	}
	return cdxCompType
}

func CreateScaComponentFromBinaryNode(node *xrayUtils.BinaryGraphNode) (component cyclonedx.Component) {
	// Create the component
	component = CreateScaComponentFromXrayCompId(node.Id)

	// Add license information to the component if it exists (deduplicate by license ID)
	licenses := cyclonedx.Licenses{}
	seen := datastructures.MakeSet[string]()
	for _, license := range node.Licenses {
		if license == "" || seen.Exists(license) {
			continue
		}
		seen.Add(license)
		licenses = append(licenses, cyclonedx.LicenseChoice{License: cdxutils.ScanLicenseToCycloneDx(license, "")})
	}
	if len(licenses) > 0 {
		component.Licenses = &licenses
	}

	// Add the path property if it exists
	if node.Path != "" {
		cdxutils.AttachEvidenceOccurrenceToComponent(&component, cyclonedx.EvidenceOccurrence{Location: node.Path})
	}

	if node.Sha1 == "" && node.Sha256 == "" {
		return
	}

	// Add hashes to the component if they exist
	hashes := []cyclonedx.Hash{}
	if node.Sha1 != "" {
		hashes = append(hashes, cyclonedx.Hash{Algorithm: cyclonedx.HashAlgoSHA1, Value: node.Sha1})
	}
	if node.Sha256 != "" {
		hashes = append(hashes, cyclonedx.Hash{Algorithm: cyclonedx.HashAlgoSHA256, Value: node.Sha256})
	}
	if len(hashes) > 0 {
		component.Hashes = &hashes
	}
	return
}

func CompTreeToSbom(trees ...*xrayUtils.BinaryGraphNode) (components *[]cyclonedx.Component, dependencies *[]cyclonedx.Dependency) {
	parsed := datastructures.MakeSet[string]()
	components = &[]cyclonedx.Component{}
	dependencies = &[]cyclonedx.Dependency{}
	for _, root := range trees {
		components, dependencies = getDataFromBinaryNode(root, parsed, components, dependencies)
	}
	if len(*components) == 0 {
		components = nil
	}
	if len(*dependencies) == 0 {
		dependencies = nil
	}
	return
}

func getDataFromBinaryNode(node *xrayUtils.BinaryGraphNode, parsed *datastructures.Set[string], components *[]cyclonedx.Component, dependencies *[]cyclonedx.Dependency) (*[]cyclonedx.Component, *[]cyclonedx.Dependency) {
	if parsed.Exists(node.Id) {
		// The node was already parsed, no need to parse it again
		return components, dependencies
	}
	parsed.Add(node.Id)
	// Create a new component and add it to the sbom
	*components = append(*components, CreateScaComponentFromBinaryNode(node))
	if len(node.Nodes) > 0 {
		// Create a matching dependency entry describing the direct dependencies
		*dependencies = append(*dependencies, cyclonedx.Dependency{Ref: techutils.XrayComponentIdToCdxComponentRef(node.Id), Dependencies: getBinaryNodeDirectDependencies(node)})
	}
	// Go through the dependencies and add them to the sbom
	for _, dependencyNode := range node.Nodes {
		components, dependencies = getDataFromBinaryNode(dependencyNode, parsed, components, dependencies)
	}
	return components, dependencies
}

func getBinaryNodeDirectDependencies(node *xrayUtils.BinaryGraphNode) (dependencies *[]string) {
	depSet := datastructures.MakeSet[string]()
	for _, dep := range node.Nodes {
		depSet.Add(techutils.XrayComponentIdToCdxComponentRef(dep.Id))
	}
	dependencies = &[]string{}
	*dependencies = depSet.ToSlice()
	slices.Sort(*dependencies)
	return
}

func IsMultiProject(sbom *cyclonedx.BOM) bool {
	if sbom == nil || sbom.Dependencies == nil {
		// No dependencies or components in the SBOM, return false
		return false
	}
	return len(cdxutils.GetRootDependenciesEntries(sbom, false)) > 1
}

func BomToTree(sbom *cyclonedx.BOM) (flatTree *xrayUtils.GraphNode, fullDependencyTrees []*xrayUtils.GraphNode) {
	return BomToFlatTree(sbom, true), BomToFullTree(sbom, true)
}

func BomToFlatTree(sbom *cyclonedx.BOM, convertToXrayCompId bool) (flatTree *xrayUtils.GraphNode) {
	flatTree = &xrayUtils.GraphNode{Id: "root"}
	if sbom == nil || sbom.Components == nil {
		return
	}
	components := datastructures.MakeSet[string]()
	// Collect all components as Xray component IDs and create a node in the flat tree
	for _, component := range *sbom.Components {
		if component.Type != cyclonedx.ComponentTypeLibrary {
			// We are only interested in libraries for the dependency tree
			continue
		}
		// Get the component ID
		id := component.PackageURL
		if convertToXrayCompId {
			id = techutils.PurlToXrayComponentId(id)
		}
		if components.Exists(id) {
			continue
		}
		components.Add(id)
		flatTree.Nodes = append(flatTree.Nodes, &xrayUtils.GraphNode{Id: id, Parent: flatTree})
	}
	return
}

func BomToFullTree(sbom *cyclonedx.BOM, convertToXrayCompId bool) (fullDependencyTrees []*xrayUtils.GraphNode) {
	if sbom == nil || sbom.Dependencies == nil {
		// No dependencies or components in the SBOM, return an empty slice
		return
	}
	dependencyAppearances := map[string]int8{}
	for _, rootEntry := range cdxutils.GetRootDependenciesEntries(sbom, false) {
		// Create a new GraphNode with ref as the ID, when populating the tree we need to use the ref as the ID
		currentTree := &xrayUtils.GraphNode{Id: rootEntry.Ref}
		populateDepsNodeDataFromBom(currentTree, sbom.Dependencies, dependencyAppearances)
		fullDependencyTrees = append(fullDependencyTrees, currentTree)
	}
	// Translate refs to Purl/Xray IDs
	for _, node := range fullDependencyTrees {
		convertRefsToPackageID(node, convertToXrayCompId, *sbom.Components...)
	}
	return
}

func populateDepsNodeDataFromBom(node *xrayUtils.GraphNode, dependencies *[]cyclonedx.Dependency, dependencyAppearances map[string]int8) {
	if node == nil {
		return
	}
	dependencyAppearances[node.Id]++
	if dependencyAppearances[node.Id] >= MaxUniqueAppearances || node.NodeHasLoop() {
		// If the node has a loop or appeared too many times, stop the recursion
		return
	}
	for _, dep := range cdxutils.GetDirectDependencies(dependencies, node.Id) {
		depNode := &xrayUtils.GraphNode{Id: dep, Parent: node}
		// Add the dependency to the current node
		node.Nodes = append(node.Nodes, depNode)
		// Recursively populate the node data
		populateDepsNodeDataFromBom(depNode, dependencies, dependencyAppearances)
	}
}

func convertRefsToPackageID(node *xrayUtils.GraphNode, convertToXrayCompId bool, components ...cyclonedx.Component) {
	if node == nil {
		return
	}
	if component := cdxutils.SearchComponentByRef(&components, node.Id); component != nil {
		node.Id = component.PackageURL
		if convertToXrayCompId {
			node.Id = techutils.PurlToXrayComponentId(node.Id)
		}
	}
	for _, dep := range node.Nodes {
		convertRefsToPackageID(dep, convertToXrayCompId, components...)
	}
}

func BomToFullCompTree(sbom *cyclonedx.BOM, isBuildInfoXray bool) (fullDependencyTrees []*xrayUtils.BinaryGraphNode) {
	if sbom == nil || sbom.Components == nil {
		// No dependencies or components in the SBOM, return an empty slice
		return
	}
	for _, rootEntry := range cdxutils.GetRootDependenciesEntries(sbom, true) {
		// Create a new GraphNode with ref as the ID
		currentTree := toBinaryNode(sbom, rootEntry.Ref)
		// Populate application tree
		populateBinaryNodeDataFromBom(currentTree, sbom)
		// Add the tree to the output list
		fullDependencyTrees = append(fullDependencyTrees, currentTree)
	}
	// Translate refs to IDs
	for _, node := range fullDependencyTrees {
		convertBinaryRefsToPackageID(node, isBuildInfoXray, *sbom.Components...)
	}
	return
}

func populateBinaryNodeDataFromBom(node *xrayUtils.BinaryGraphNode, sbom *cyclonedx.BOM) {
	if node == nil {
		return
	}
	for _, dep := range cdxutils.GetDirectDependencies(sbom.Dependencies, node.Id) {
		depNode := toBinaryNode(sbom, dep)
		// Add the dependency to the current node
		node.Nodes = append(node.Nodes, depNode)
		// Recursively populate the node data
		populateBinaryNodeDataFromBom(depNode, sbom)
	}
}

func toBinaryNode(sbom *cyclonedx.BOM, ref string) *xrayUtils.BinaryGraphNode {
	component := cdxutils.SearchComponentByRef(sbom.Components, ref)
	if component == nil {
		log.Debug(fmt.Sprintf("Binary Component with ref %s not found in SBOM, skipping.", ref))
		return nil
	}
	// Create a new BinaryGraphNode and set its ID
	node := &xrayUtils.BinaryGraphNode{Id: component.BOMRef}
	if component.Licenses != nil {
		// Add the licenses to the node
		for _, license := range *component.Licenses {
			if key := cdxutils.LicenseKey(license.License); key != "" {
				node.Licenses = append(node.Licenses, key)
			}
		}
	}
	if component.Hashes != nil {
		// Add the hashes to the node
		for _, hash := range *component.Hashes {
			switch hash.Algorithm {
			case cyclonedx.HashAlgoSHA1:
				node.Sha1 = hash.Value
			case cyclonedx.HashAlgoSHA256:
				node.Sha256 = hash.Value
			}
		}
	}
	if component.Evidence != nil && component.Evidence.Occurrences != nil && len(*component.Evidence.Occurrences) > 0 {
		// Add the path property if it exists
		if len(*component.Evidence.Occurrences) > 1 {
			log.Warn(fmt.Sprintf("Multiple occurrences found for component %s, using the first one.", component.BOMRef))
		}
		node.Path = (*component.Evidence.Occurrences)[0].Location
	}
	return node
}

func convertBinaryRefsToPackageID(node *xrayUtils.BinaryGraphNode, isBuildInfoXray bool, components ...cyclonedx.Component) {
	if node == nil {
		return
	}
	if component := cdxutils.SearchComponentByRef(&components, node.Id); component != nil {
		node.Id = component.PackageURL
		if isBuildInfoXray {
			node.Id = techutils.PurlToXrayComponentId(node.Id)
		}
	}
	for _, dep := range node.Nodes {
		convertBinaryRefsToPackageID(dep, isBuildInfoXray, components...)
	}
}

func ScanResponseToSbom(destination *cyclonedx.BOM, scanResponse services.ScanResponse) (err error) {
	target := ScanTarget{}
	if err = ForEachScanGraphVulnerability(target, []string{}, scanResponse.Vulnerabilities, false, []*sarif.Run{}, ParseScanGraphVulnerabilityToSbom(destination)); err != nil {
		return
	}
	return ForEachLicense(target, scanResponse.Licenses, ParseScanGraphLicenseToSbom(destination))
}

func ParseScanGraphLicenseToSbom(destination *cyclonedx.BOM) ParseLicenseFunc {
	return func(license services.License, impactedPackagesId string, directComponents []formats.ComponentRow, impactPaths [][]formats.ComponentRow) error {
		if impactedPackagesId == "" {
			// License without any impacted packages, we skip for now
			log.Warn(fmt.Sprintf("License %s without any impacted component, skip attaching it to the SBOM", license.Key))
			return nil
		}
		// Add the license related component if it is not already existing
		affectedComponent := GetOrCreateScaComponent(destination, impactedPackagesId)
		// Attach the license to the component
		cdxutils.AttachLicenseToComponent(affectedComponent, cyclonedx.LicenseChoice{
			License: cdxutils.ScanLicenseToCycloneDx(license.Key, license.Name),
		})
		return nil
	}
}

func GetXrayService() *cyclonedx.Service {
	return &cyclonedx.Service{Name: utils.XrayToolName}
}

func ParseScanGraphVulnerabilityToSbom(destination *cyclonedx.BOM) ParseScanGraphVulnerabilityFunc {
	// Prepare the information needed to create the SCA vulnerability
	xrayService := GetXrayService()
	return func(vulnerability services.Vulnerability, cves []formats.CveRow, applicabilityStatus jasutils.ApplicabilityStatus, severity severityutils.Severity, impactedPackagesId string, fixedVersion []string, directComponents []formats.ComponentRow, impactPaths [][]formats.ComponentRow) error {
		var affectedComponent *cyclonedx.Component
		if impactedPackagesId != "" {
			// Add the vulnerability related component if it is not already existing
			affectedComponent = GetOrCreateScaComponent(destination, impactedPackagesId)
		}
		// Extract the vulnerability CVE's information and create the SCA vulnerability for each
		cveIds, applicability, cwes, ratings := ExtractIssuesInfoForCdx(vulnerability.IssueId, cves, severity, applicabilityStatus, xrayService)
		extendedInformation := ""
		if vulnerability.ExtendedInformation != nil {
			extendedInformation = vulnerability.ExtendedInformation.FullDescription
		}
		for i := range cveIds {
			params := cdxutils.CdxVulnerabilityParams{
				Ref:         cveIds[i],
				Ratings:     ratings[i],
				CWE:         cwes[i],
				ID:          vulnerability.IssueId,
				Description: vulnerability.Summary,
				Details:     extendedInformation,
				References:  vulnerability.References,
				Service:     xrayService,
			}
			vulnerability := cdxutils.GetOrCreateScaIssue(destination, params)
			if affectedComponent != nil {
				// Attach the affected impacted library component to the vulnerability
				cdxutils.AttachComponentAffects(vulnerability, *affectedComponent, func(affectedComponent cyclonedx.Component) cyclonedx.Affects {
					return cdxutils.CreateScaImpactedAffects(affectedComponent, fixedVersion)
				})
			}
			// Attach JAS information to the vulnerability
			AttachApplicabilityToVulnerability(destination, vulnerability, applicability[i])
		}
		return nil
	}
}

// EnrichSbomWithApplicability merges contextual-analysis evidence into the canonical enriched SBOM.
func EnrichSbomWithApplicability(bom *cyclonedx.BOM, entitledForJas bool, applicabilityRuns []*sarif.Run) error {
	if bom == nil || !entitledForJas || len(applicabilityRuns) == 0 {
		return nil
	}
	return ForEachScaBomVulnerability(ScanTarget{}, bom, true, applicabilityRuns,
		func(vulnerability cyclonedx.Vulnerability, _ *cyclonedx.Component, _ *[]cyclonedx.AffectedVersions, applicability *formats.Applicability, _ severityutils.Severity) error {
			if applicability == nil {
				return nil
			}
			if v := cdxutils.SearchVulnerabilityByRef(bom, vulnerability.BOMRef); v != nil {
				AttachApplicabilityToVulnerability(bom, v, applicability)
			}
			return nil
		},
	)
}

func AttachApplicabilityToVulnerability(destination *cyclonedx.BOM, vulnerability *cyclonedx.Vulnerability, applicability *formats.Applicability) {
	if applicability == nil || applicability.Status == jasutils.NotScanned.String() || vulnerability == nil {
		// No applicability to attach
		return
	}
	// Add standard cyclonedx vulnerability analysis attribute if it does not exist
	if vulnerability.Analysis == nil {
		vulnerability.Analysis = getVulnerabilityAnalysis(applicability)
	}
	// Add JFrog specific CA properties to the vulnerability
	vulnerability.Properties = cdxutils.AppendProperties(vulnerability.Properties, cyclonedx.Property{
		Name:  ApplicabilityStatusPropertyName,
		Value: applicability.Status,
	})
	for _, evidence := range applicability.Evidence {
		// Get or create the file component from the BOM
		fileComponent := GetOrCreateFileComponent(destination, evidence.File)
		properties := []cyclonedx.Property{
			{
				Name:  fmt.Sprintf(ApplicabilityEvidencePropertyTemplate, fileComponent.BOMRef, evidence.StartLine, evidence.StartColumn, evidence.EndLine, evidence.EndColumn),
				Value: evidence.Snippet,
			},
			{
				Name:  fmt.Sprintf(ApplicabilityEvidenceReasonPropertyTemplate, fileComponent.BOMRef, evidence.StartLine, evidence.StartColumn, evidence.EndLine, evidence.EndColumn),
				Value: evidence.Reason,
			},
		}
		if evidence.TransitivePaths != "" {
			properties = append(properties, cyclonedx.Property{
				Name:  fmt.Sprintf(ApplicabilityEvidenceTransitivePathsPropertyTemplate, fileComponent.BOMRef, evidence.StartLine, evidence.StartColumn, evidence.EndLine, evidence.EndColumn),
				Value: evidence.TransitivePaths,
			})
		}
		// Attach the fileComponent evidence affects to the vulnerability and add the evidence snippet
		AddFileIssueAffects(vulnerability, *fileComponent, properties...)
	}
}

func getVulnerabilityAnalysis(applicability *formats.Applicability) *cyclonedx.VulnerabilityAnalysis {
	status := jasutils.ConvertToApplicabilityStatus(applicability.Status)
	state := jasutils.ApplicabilityStatusToImpactAnalysisState(status)
	if state == nil {
		// No specific impact analysis state, return nil
		return nil
	}
	// Add justification if the status is NotApplicable
	var justification cyclonedx.ImpactAnalysisJustification
	if status == jasutils.NotApplicable {
		justification = cyclonedx.IAJCodeNotReachable
	}
	// Create a new vulnerability analysis with the applicability status
	return &cyclonedx.VulnerabilityAnalysis{
		State:         *state,
		Detail:        applicability.ScannerDescription,
		Justification: justification,
	}
}

func GetOrCreateFileComponent(destination *cyclonedx.BOM, filePathOrUri string) (component *cyclonedx.Component) {
	if component = cdxutils.SearchComponentByRef(destination.Components, cdxutils.GetFileRef(filePathOrUri)); component != nil {
		return
	}
	if destination.Components == nil {
		destination.Components = &[]cyclonedx.Component{}
	}
	*destination.Components = append(*destination.Components, cdxutils.CreateFileOrDirComponent(filePathOrUri))
	return &(*destination.Components)[len(*destination.Components)-1]
}

func AddFileIssueAffects(issue *cyclonedx.Vulnerability, fileComponent cyclonedx.Component, properties ...cyclonedx.Property) {
	cdxutils.AttachComponentAffects(issue, fileComponent, func(affectedComponent cyclonedx.Component) cyclonedx.Affects {
		return cyclonedx.Affects{Ref: affectedComponent.BOMRef}
	}, properties...)
}

func ExtractIssuesInfoForCdx(issueId string, cves []formats.CveRow, severity severityutils.Severity, applicabilityStatus jasutils.ApplicabilityStatus, service *cyclonedx.Service) (cveIds []string, statuses []*formats.Applicability, cwe [][]string, ratings [][]cyclonedx.VulnerabilityRating) {
	if len(cves) == 0 {
		cveIds = append(cveIds, issueId)
		ratings = [][]cyclonedx.VulnerabilityRating{{severityutils.CreateSeverityRating(severity, applicabilityStatus, service)}}
		if applicabilityStatus != jasutils.NotScanned {
			statuses = []*formats.Applicability{{Status: string(applicabilityStatus)}}
		} else {
			statuses = []*formats.Applicability{nil}
		}
		cwe = [][]string{{}}
		return
	}
	for _, cve := range cves {
		cveIds = append(cveIds, cve.Id)
		cwe = append(cwe, cve.Cwe)
		ratings = append(ratings, append(CreateCveRatings(cve), severityutils.CreateSeverityRating(severity, applicabilityStatus, service)))
		var cveApplicability *formats.Applicability
		if cve.Applicability != nil {
			cveApplicability = cve.Applicability
		} else if applicabilityStatus != jasutils.NotScanned {
			cveApplicability = &formats.Applicability{Status: applicabilityStatus.String()}
		}
		statuses = append(statuses, cveApplicability)
	}
	return
}

func CreateCveRatings(cve formats.CveRow) (ratings []cyclonedx.VulnerabilityRating) {
	if cve.CvssV2 != "" {
		ratings = append(ratings, cyclonedx.VulnerabilityRating{
			Source: &cyclonedx.Source{
				Name: utils.XrayToolName,
			},
			Score:  severityutils.GetCvssScore(cve.CvssV2),
			Vector: cve.CvssV2Vector,
			Method: cyclonedx.ScoringMethodCVSSv2,
		})
	}
	if cve.CvssV3 != "" {
		ratings = append(ratings, cyclonedx.VulnerabilityRating{
			Source: &cyclonedx.Source{
				Name: utils.XrayToolName,
			},
			Score:  severityutils.GetCvssScore(cve.CvssV3),
			Vector: cve.CvssV3Vector,
			Method: cyclonedx.ScoringMethodCVSSv3,
		})
	}
	return
}

func GetOrCreateScaComponent(destination *cyclonedx.BOM, xrayCompId string) (libComponent *cyclonedx.Component) {
	ref := techutils.XrayComponentIdToCdxComponentRef(xrayCompId)
	// Check if the component already exists in the BOM
	if component := cdxutils.SearchComponentByRef(destination.Components, ref); component != nil {
		// The component already exists, return it
		return component
	}
	// Create a new component, add it to the BOM and return it
	if destination.Components == nil {
		destination.Components = &[]cyclonedx.Component{}
	}
	component := CreateScaComponentFromXrayCompId(xrayCompId)
	*destination.Components = append(*destination.Components, component)
	return &(*destination.Components)[len(*destination.Components)-1]
}

func CdxToFixedVersions(affectedVersions *[]cyclonedx.AffectedVersions) (fixedVersion []string) {
	fixedVersion = []string{}
	if affectedVersions == nil || len(*affectedVersions) == 0 {
		return
	}
	for _, version := range *affectedVersions {
		if version.Version != "" {
			fixedVersion = append(fixedVersion, version.Version)
		}
	}
	return
}

func ExtractComponentDirectComponentsInBOM(bomIndex *cdxutils.BOMIndex, component cyclonedx.Component, impactPaths [][]formats.ComponentRow) (directComponents []formats.ComponentRow) {
	if relation := bomIndex.GetComponentRelation(component.BOMRef); relation == cdxutils.RootRelation || relation == cdxutils.DirectRelation {
		// The component is a root or direct dependency, no parents to extract, return the component itself
		directComponents = append(directComponents, formats.ComponentRow{
			Id:        component.BOMRef,
			Name:      component.Name,
			Version:   component.Version,
			Evidences: CdxEvidencesToLocations(component),
		})
		return
	}
	// The component is a transitive dependency, go over path from start until we find the first direct dependency relation
	for _, path := range impactPaths {
		for _, pathComponent := range path {
			if relation := bomIndex.GetComponentRelation(pathComponent.Id); relation == cdxutils.DirectRelation {
				directComponents = append(directComponents, pathComponent)
				break
			}
		}
	}
	return
}

func CdxEvidencesToPreferredLocation(component cyclonedx.Component) (location *formats.Location) {
	if component.Evidence == nil || component.Evidence.Occurrences == nil || len(*component.Evidence.Occurrences) == 0 {
		return nil
	}
	if len(*component.Evidence.Occurrences) == 1 {
		return &formats.Location{
			File: (*component.Evidence.Occurrences)[0].Location,
		}
	}
	// We need to pick the preferred location from the evidences (we prefer descriptors over lock files)
	if location := firstDescriptorLocation(*component.Evidence.Occurrences, false); location != nil {
		return location
	}
	if location := firstDescriptorLocation(*component.Evidence.Occurrences, true); location != nil {
		return location
	}
	// We take the first location as the main location
	log.Debug(fmt.Sprintf("Multiple locations found for component %s evidence, using the first one as location", component.Name))
	return &formats.Location{
		File: (*component.Evidence.Occurrences)[0].Location,
	}
}

func firstDescriptorLocation(occurrences []cyclonedx.EvidenceOccurrence, allowLockFile bool) *formats.Location {
	for _, occurrence := range occurrences {
		if techutils.IsTechnologyDescriptor(occurrence.Location) == techutils.NoTech {
			continue
		}
		if !allowLockFile && techutils.IsLockFilePackageDescriptor(occurrence.Location) {
			continue
		}
		return &formats.Location{File: occurrence.Location}
	}
	return nil
}

func getExternalReferencesUrls(component cyclonedx.Component) (externalReferences []string) {
	if component.ExternalReferences != nil && len(*component.ExternalReferences) > 0 {
		for _, externalReference := range *component.ExternalReferences {
			if externalReference.URL != "" {
				externalReferences = append(externalReferences, externalReference.URL)
			}
		}
	}
	return externalReferences
}

func CdxEvidencesToLocations(component cyclonedx.Component, externalReferences ...string) (evidences []formats.Location) {
	if component.Evidence == nil || component.Evidence.Occurrences == nil || len(*component.Evidence.Occurrences) == 0 {
		return nil
	}

	for _, occurrence := range *component.Evidence.Occurrences {
		startLine := 0
		if occurrence.Line != nil {
			startLine = *occurrence.Line
		}
		evidences = append(evidences, formats.Location{
			File:               occurrence.Location,
			StartLine:          startLine,
			ExternalReferences: externalReferences,
		})
	}
	return
}

func GetBestLocation(component formats.ComponentRow) string {
	if component.PreferredLocation != nil {
		return strings.TrimSpace(component.PreferredLocation.File)
	}
	for _, evidence := range component.Evidences {
		if strings.TrimSpace(evidence.File) != "" {
			return strings.TrimSpace(evidence.File)
		}
	}
	return ""
}

func CdxVulnToCveRows(vulnerability cyclonedx.Vulnerability, applicability *formats.Applicability) (cveRows []formats.CveRow) {
	cwes := []string{}
	if vulnerability.CWEs != nil {
		for _, cwe := range *vulnerability.CWEs {
			cwes = append(cwes, strconv.Itoa(cwe))
		}
	}
	cvssV2 := ""
	cvssV2Vector := ""
	if rating := cdxutils.SearchRating(vulnerability.Ratings, cyclonedx.ScoringMethodCVSSv2); rating != nil {
		if rating.Score != nil {
			// convert the score to string using fmt.Sprintf to ensure it is a string
			cvssV2 = fmt.Sprintf("%v", *rating.Score)
		}
		cvssV2Vector = rating.Vector
	}
	cvssV3 := ""
	cvssV3Vector := ""
	if rating := cdxutils.SearchRating(vulnerability.Ratings, cyclonedx.ScoringMethodCVSSv3); rating != nil {
		if rating.Score != nil {
			// convert the score to string using fmt.Sprintf to ensure it is a string
			cvssV3 = fmt.Sprintf("%v", *rating.Score)
		}
		cvssV3Vector = rating.Vector
	}
	// If vulnerability ID starts with "CVE-", we consider it a CVE ID.
	if strings.HasPrefix(vulnerability.BOMRef, "CVE-") {
		cveRows = append(cveRows, formats.CveRow{
			Id:            vulnerability.BOMRef,
			Cwe:           cwes,
			Applicability: applicability,
			CvssV2:        cvssV2,
			CvssV2Vector:  cvssV2Vector,
			CvssV3:        cvssV3,
			CvssV3Vector:  cvssV3Vector,
		})
	}
	return
}

func ConvertJfrogResearchInformation(extendedInfo *services.ExtendedInformation) *formats.JfrogResearchInformation {
	if extendedInfo == nil {
		return nil
	}
	var severityReasons []formats.JfrogResearchSeverityReason
	for _, severityReason := range extendedInfo.JfrogResearchSeverityReasons {
		severityReasons = append(severityReasons, formats.JfrogResearchSeverityReason{
			Name:        severityReason.Name,
			Description: severityReason.Description,
			IsPositive:  severityReason.IsPositive,
		})
	}
	return &formats.JfrogResearchInformation{
		Summary:         extendedInfo.ShortDescription,
		Details:         extendedInfo.FullDescription,
		SeverityDetails: formats.SeverityDetails{Severity: extendedInfo.JfrogResearchSeverity},
		SeverityReasons: severityReasons,
		Remediation:     extendedInfo.Remediation,
	}
}
