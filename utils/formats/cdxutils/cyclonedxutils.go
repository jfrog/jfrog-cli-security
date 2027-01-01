package cdxutils

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/google/uuid"
	"github.com/owenrumney/go-sarif/v3/pkg/report/v210/sarif"

	"github.com/jfrog/gofrog/datastructures"

	"github.com/jfrog/jfrog-client-go/utils/log"
	xrayutils "github.com/jfrog/jfrog-client-go/xray/services/utils"

	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-cli-security/utils/techutils"
)

type FullBOM struct {
	cyclonedx.BOM
	Sast []*sarif.Run `json:"sast,omitempty"`
}

type BOMIndex struct {
	componentByRef map[string]*cyclonedx.Component
	parentsByChild map[string][]*cyclonedx.Component
	rootRefs       *datastructures.Set[string]
}

// Regular expression to match CWE IDs, which can be in the format "CWE-1234" or just "1234".
var cweSupportedPattern = regexp.MustCompile(`(?:CWE-)?(\d+)`)

const (
	// Indicates that the component is a root component in the BOM
	RootRelation ComponentRelation = "root"
	// Indicates that the component is a direct dependency of another component
	DirectRelation ComponentRelation = "direct"
	// Indicates that the component is a transitive dependency of another component
	TransitiveRelation ComponentRelation = "transitive"
	// Undefined relation
	UnknownRelation ComponentRelation = ""

	// JFrog specific properties
	JfrogRelationProperty = "jfrog:dependency:type"
)

type ComponentRelation string

func GetProperty(properties *[]cyclonedx.Property, name string) *cyclonedx.Property {
	if properties == nil || len(*properties) == 0 || name == "" {
		return nil
	}
	for _, property := range *properties {
		if property.Name == name {
			return &property
		}
	}
	return nil
}

// AppendProperties appends new properties to the existing properties list and returns the updated list.
func AppendProperties(properties *[]cyclonedx.Property, newProperties ...cyclonedx.Property) *[]cyclonedx.Property {
	for _, property := range newProperties {
		// Check if the property already exists
		if existingProperty := searchProperty(properties, property.Name); existingProperty != nil {
			// The property already exists
			continue
		}
		if properties == nil {
			properties = &[]cyclonedx.Property{}
		}
		// The property does not exist, append it to the list
		*properties = append(*properties, property)
	}
	return properties
}

// SearchProperty searches for a property by name in the provided properties list.
func searchProperty(properties *[]cyclonedx.Property, name string) *cyclonedx.Property {
	if properties == nil || len(*properties) == 0 || name == "" {
		return nil
	}
	for _, property := range *properties {
		if property.Name == name {
			return &property
		}
	}
	return nil
}

// SearchDependencyEntry searches for a dependency entry by reference in the provided dependencies list.
func SearchDependencyEntry(dependencies *[]cyclonedx.Dependency, ref string) *cyclonedx.Dependency {
	if dependencies == nil || len(*dependencies) == 0 {
		return nil
	}
	for _, dependency := range *dependencies {
		if dependency.Ref == ref {
			return &dependency
		}
	}
	return nil
}

func GetJfrogRelationProperty(component *cyclonedx.Component) ComponentRelation {
	if component == nil || component.Properties == nil || len(*component.Properties) == 0 {
		return UnknownRelation
	}
	property := GetProperty(component.Properties, JfrogRelationProperty)
	if property == nil || property.Value == "" {
		return UnknownRelation
	}
	return ComponentRelation(property.Value)
}

func NewBOMIndex(bom *cyclonedx.BOM, skipDefaultRoot bool) *BOMIndex {
	idx := &BOMIndex{
		componentByRef: map[string]*cyclonedx.Component{},
		parentsByChild: map[string][]*cyclonedx.Component{},
		rootRefs:       datastructures.MakeSet[string](),
	}
	if bom == nil {
		return idx
	}
	if bom.Components != nil {
		for i := range *bom.Components {
			comp := &(*bom.Components)[i]
			idx.componentByRef[comp.BOMRef] = comp
		}
	}
	if bom.Dependencies != nil {
		for _, dep := range *bom.Dependencies {
			if dep.Dependencies == nil {
				continue
			}
			parent := idx.componentByRef[dep.Ref]
			if parent == nil {
				continue
			}
			for _, childRef := range *dep.Dependencies {
				idx.parentsByChild[childRef] = append(idx.parentsByChild[childRef], parent)
			}
		}
	}
	for _, root := range GetRootDependenciesEntries(bom, skipDefaultRoot) {
		idx.rootRefs.Add(root.Ref)
	}
	return idx
}

func (idx *BOMIndex) GetComponent(ref string) *cyclonedx.Component {
	return idx.componentByRef[ref]
}

func (idx *BOMIndex) GetParents(ref string) []*cyclonedx.Component {
	return idx.parentsByChild[ref]
}

func (idx *BOMIndex) GetComponentRelation(componentRef string) ComponentRelation {
	component := idx.componentByRef[componentRef]
	if component == nil || component.Type != cyclonedx.ComponentTypeLibrary {
		return UnknownRelation
	}
	if relation := GetJfrogRelationProperty(component); relation != UnknownRelation {
		return relation
	}
	if idx.rootRefs.Exists(componentRef) {
		return RootRelation
	}
	parents := idx.parentsByChild[componentRef]
	if len(parents) == 0 {
		return DirectRelation
	}
	for _, parent := range parents {
		if idx.rootRefs.Exists(parent.BOMRef) {
			return DirectRelation
		}
	}
	return TransitiveRelation
}

// HasNonRootParent reports whether the component is also pulled in by another dependency (a parent that is not a root),
// meaning it is reachable through an indirect route in addition to any direct declaration.
func (idx *BOMIndex) HasNonRootParent(componentRef string) bool {
	for _, parent := range idx.parentsByChild[componentRef] {
		if !idx.rootRefs.Exists(parent.BOMRef) {
			return true
		}
	}
	return false
}

func GetDirectDependencies(dependencies *[]cyclonedx.Dependency, ref string) []string {
	depEntry := SearchDependencyEntry(dependencies, ref)
	if depEntry == nil || depEntry.Dependencies == nil || len(*depEntry.Dependencies) == 0 {
		// No dependencies found for the given reference
		return []string{}
	}
	return *depEntry.Dependencies
}

func GetRootDependenciesEntries(bom *cyclonedx.BOM, skipDefaultRoot bool) (roots []cyclonedx.Dependency) {
	roots = []cyclonedx.Dependency{}
	if bom == nil || bom.Components == nil || len(*bom.Components) == 0 {
		return
	}
	// First, let collect all Jfrog defined root components if exists
	for _, comp := range *bom.Components {
		if GetJfrogRelationProperty(&comp) == RootRelation {
			if compDepEntry := SearchDependencyEntry(bom.Dependencies, comp.BOMRef); compDepEntry != nil {
				roots = append(roots, *compDepEntry)
			} else {
				roots = append(roots, cyclonedx.Dependency{Ref: comp.BOMRef})
			}
		}
	}
	if len(roots) > 0 {
		// Jfrog defined roots found, return them
		return
	}
	// Create a Set to track all references that are listed in `dependsOn`
	refs := datastructures.MakeSet[string]()
	dependedRefs := datastructures.MakeSet[string]()
	// Populate the maps
	if bom.Dependencies != nil {
		for _, dep := range *bom.Dependencies {
			refs.Add(dep.Ref)
			if dep.Ref == "" || dep.Dependencies == nil {
				// No dependencies, continue
				continue
			}
			for _, dependsOn := range *dep.Dependencies {
				dependedRefs.Add(dependsOn)
			}
		}
		// Identify root dependencies (those not listed in any `dependsOn`)
		for _, id := range refs.ToSlice() {
			if dep := SearchDependencyEntry(bom.Dependencies, id); dep != nil && !dependedRefs.Exists(dep.Ref) {
				// This is a root dependency, add it
				roots = append(roots, potentialRootDependencyToRoots(bom, *dep, skipDefaultRoot)...)
			}
		}
	}
	if len(roots) == 0 && bom.Components != nil && len(*bom.Components) > 0 {
		for _, comp := range *bom.Components {
			if comp.BOMRef != "" && comp.Type == cyclonedx.ComponentTypeLibrary && !refs.Exists(comp.BOMRef) {
				// If no root dependencies were found, add all library components as roots
				roots = append(roots, cyclonedx.Dependency{Ref: comp.BOMRef})
			}
		}
	}
	return
}

// For some technologies, inserting 'root' as dummy component, in this case the actual roots are the dependencies of this component.
func potentialRootDependencyToRoots(bom *cyclonedx.BOM, dependency cyclonedx.Dependency, skipDefaultRoot bool) (roots []cyclonedx.Dependency) {
	if strings.Contains(dependency.Ref, techutils.ToPackageRef("root", "", "")) && skipDefaultRoot {
		// dummy root, the actual roots are the dependencies of this component.
		roots = []cyclonedx.Dependency{}
		if dependency.Dependencies == nil || len(*dependency.Dependencies) == 0 {
			return
		}
		for _, dep := range *dependency.Dependencies {
			if found := SearchDependencyEntry(bom.Dependencies, dep); found != nil {
				roots = append(roots, *found)
			} else if found := SearchComponentByRef(bom.Components, dep); found != nil {
				// Root without dependencies
				roots = append(roots, cyclonedx.Dependency{Ref: found.BOMRef})
			}
		}
	}
	// This is a potential root dependency
	depComponent := SearchComponentByRef(bom.Components, dependency.Ref)
	if depComponent != nil && depComponent.Type == cyclonedx.ComponentTypeLibrary {
		// The component is the root
		return append(roots, dependency)
	}
	// In Xray-Lib-Plugin the root can be a file or directory component (the Metadata component) and the actual roots are the component children
	if depComponent != nil && depComponent.Type == cyclonedx.ComponentTypeLibrary {
		roots = append(roots, dependency)
	} else if bom.Metadata != nil && bom.Metadata.Component != nil && bom.Metadata.Component.BOMRef == dependency.Ref {
		for _, root := range *dependency.Dependencies {
			if rootDepEntry := SearchDependencyEntry(bom.Dependencies, root); rootDepEntry != nil {
				roots = append(roots, *rootDepEntry)
			}
		}
	}
	return
}

func SearchComponentByRef(components *[]cyclonedx.Component, ref string) (component *cyclonedx.Component) {
	if components == nil || len(*components) == 0 {
		return
	}
	for i, comp := range *components {
		if comp.BOMRef == ref {
			return &(*components)[i]
		}
	}
	return
}

func SearchComponentByCleanPurl(components *[]cyclonedx.Component, purl string) (component *cyclonedx.Component) {
	if components == nil || len(*components) == 0 {
		return
	}
	for i, comp := range *components {
		if techutils.PurlToXrayComponentId(comp.PackageURL) == techutils.PurlToXrayComponentId(purl) {
			return &(*components)[i]
		}
	}
	return
}

func CreateFileOrDirComponent(filePathOrUri string, relatedProperties ...cyclonedx.Property) (component cyclonedx.Component) {
	component = cyclonedx.Component{
		BOMRef: GetFileRef(filePathOrUri),
		Type:   cyclonedx.ComponentTypeFile,
		Name:   convertToFileUrlIfNeeded(filePathOrUri),
	}
	component.Properties = AppendProperties(component.Properties, relatedProperties...)
	return
}

func GetFileRef(filePathOrUri string) string {
	uri := convertToFileUrlIfNeeded(filePathOrUri)
	wdRef, err := utils.Md5Hash(uri)
	if err != nil {
		return uri
	}
	return fmt.Sprintf("file:%s", wdRef)
}

func convertToFileUrlIfNeeded(location string) string {
	return filepath.ToSlash(location)
}

func ConvertToAffectedVersions(affectedComponent cyclonedx.Component, fixedVersion []string) *[]cyclonedx.AffectedVersions {
	if len(fixedVersion) == 0 {
		return nil
	}
	affected := CreateScaImpactedAffects(affectedComponent, fixedVersion)
	if affected.Range == nil {
		return nil
	}
	notAffectedVersions := []cyclonedx.AffectedVersions{}
	for _, version := range *affected.Range {
		if version.Status == cyclonedx.VulnerabilityStatusNotAffected {
			notAffectedVersions = append(notAffectedVersions, version)
		}
	}
	if len(notAffectedVersions) == 0 {
		return nil
	}
	return &notAffectedVersions
}

func Exclude(bom cyclonedx.BOM, componentsToExclude ...cyclonedx.Component) (filteredSbom *cyclonedx.BOM) {
	if bom.Components == nil || len(*bom.Components) == 0 {
		// No components to filter, return the original BOM
		return &bom
	}
	if bom.Dependencies == nil || len(*bom.Dependencies) == 0 {
		// No dependency graph at all (e.g. a library root with no declared dependencies): excluding is
		// just a purl match against componentsToExclude, nothing to untangle.
		return excludeComponentsOnly(bom, componentsToExclude)
	}
	filteredSbom = &bom
	matchedRefs := datastructures.MakeSet[string]()
	for _, compToExclude := range componentsToExclude {
		excludePurl := techutils.PurlToXrayComponentId(compToExclude.PackageURL)
		for _, comp := range *bom.Components {
			// Match by normalized purl: every component sharing it (e.g. same name+version with a
			// different hash) is a distinct bom-ref and must be tracked - and later excluded - on its own.
			if techutils.PurlToXrayComponentId(comp.PackageURL) == excludePurl {
				matchedRefs.Add(comp.BOMRef)
			}
		}
	}
	// A matched (unchanged) component is only excluded once it cannot reach anything real - no new or
	// changed component, and no other matched component that itself can. Root or not, a matched node with
	// a real descendant must stay to anchor it, and a closed group of matched nodes with no escape (a
	// monorepo wrapper's two packages depending on each other, for instance) is excluded together.
	escapingRefs := calculateEscapingRefs(bom.Dependencies, bom.Components, matchedRefs)
	toExcludeRefs := datastructures.MakeSet[string]()
	for _, ref := range matchedRefs.ToSlice() {
		if !escapingRefs.Exists(ref) {
			toExcludeRefs.Add(ref)
		}
	}
	filteredSbom.Dependencies = excludeFromDependencies(filteredSbom.Dependencies, toExcludeRefs)
	toExclude := datastructures.MakeSet[string]()
	for _, comp := range *filteredSbom.Components {
		if comp.Type != cyclonedx.ComponentTypeLibrary {
			// Only exclude library components
			continue
		}
		// Count the number of references to this component in the dependencies
		dependencyRefCount := 0
		for _, dependency := range *filteredSbom.Dependencies {
			if dependency.Ref == comp.BOMRef {
				// This dependency references the component, increment the count
				dependencyRefCount++
			}
			if dependency.Dependencies == nil || len(*dependency.Dependencies) == 0 {
				// No dependencies, continue to the next dependency
				continue
			}
			for _, depRef := range *dependency.Dependencies {
				if depRef == comp.BOMRef {
					// This dependency references the component, increment the count
					dependencyRefCount++
				}
			}
		}
		if dependencyRefCount == 0 {
			// This component is not referenced by any dependencies, mark it for exclusion
			toExclude.Add(comp.BOMRef)
		}
	}
	filteredSbom.Components = excludeFromComponents(bom.Components, toExclude.ToSlice()...)
	cleanDeps := make([]cyclonedx.Dependency, 0, len(*filteredSbom.Dependencies))
	for _, dep := range *filteredSbom.Dependencies {
		if dep.Dependencies != nil && len(*dep.Dependencies) > 0 {
			cleanDeps = append(cleanDeps, dep)
		}
	}
	filteredSbom.Dependencies = &cleanDeps
	return filteredSbom
}

// calculateEscapingRefs returns the subset of matchedRefs that can reach, via any dependsOn path, a
// component outside matchedRefs - i.e. something new or changed that must not be silently dropped. A
// matched ref that cannot escape has nothing real left underneath it, including a ref stuck in a cycle
// made up entirely of other non-escaping matched refs.
func calculateEscapingRefs(dependencies *[]cyclonedx.Dependency, components *[]cyclonedx.Component, matchedRefs *datastructures.Set[string]) *datastructures.Set[string] {
	escapes := datastructures.MakeSet[string]()
	for {
		changed := false
		for _, ref := range matchedRefs.ToSlice() {
			if escapes.Exists(ref) {
				continue
			}
			for _, child := range GetDirectDependencies(dependencies, ref) {
				if SearchComponentByRef(components, child) == nil {
					// Not a real component (e.g. a dangling/malformed dependsOn ref) - no signal either way
					continue
				}
				if !matchedRefs.Exists(child) || escapes.Exists(child) {
					escapes.Add(ref)
					changed = true
					break
				}
			}
		}
		if !changed {
			break
		}
	}
	return escapes
}

// excludeComponentsOnly drops any component matching componentsToExclude by purl, used when the BOM has
// no dependency graph at all so there is no parent/child structure to preserve.
func excludeComponentsOnly(bom cyclonedx.BOM, componentsToExclude []cyclonedx.Component) *cyclonedx.BOM {
	excludePurls := datastructures.MakeSet[string]()
	for _, comp := range componentsToExclude {
		excludePurls.Add(techutils.PurlToXrayComponentId(comp.PackageURL))
	}
	kept := make([]cyclonedx.Component, 0, len(*bom.Components))
	for _, comp := range *bom.Components {
		if excludePurls.Exists(techutils.PurlToXrayComponentId(comp.PackageURL)) {
			continue
		}
		kept = append(kept, comp)
	}
	bom.Components = &kept
	return &bom
}

func excludeFromComponents(components *[]cyclonedx.Component, excludeComponents ...string) *[]cyclonedx.Component {
	if components == nil || len(*components) == 0 || len(excludeComponents) == 0 {
		return components
	}
	excludeRefs := datastructures.MakeSet[string]()
	for _, compRef := range excludeComponents {
		excludeRefs.Add(compRef)
	}
	filteredComponents := []cyclonedx.Component{}
	for _, comp := range *components {
		if !excludeRefs.Exists(comp.BOMRef) {
			filteredComponents = append(filteredComponents, comp)
		}
	}
	return &filteredComponents
}

// excludeFromDependencies drops excludeRefs's own dependsOn entries entirely and strips them wherever they
// appear as someone else's child. Matching is by bom-ref, not purl: two distinct components can share a
// normalized purl (e.g. same name+version with a different hash), and only the refs actually decided for
// exclusion must be touched, never every component with the same identity.
func excludeFromDependencies(dependencies *[]cyclonedx.Dependency, excludeRefs *datastructures.Set[string]) *[]cyclonedx.Dependency {
	if dependencies == nil || len(*dependencies) == 0 || len(excludeRefs.ToSlice()) == 0 {
		return dependencies
	}
	filteredDependencies := []cyclonedx.Dependency{}
	for _, dep := range *dependencies {
		if excludeRefs.Exists(dep.Ref) {
			// This dependency is excluded, skip it
			continue
		}
		filteredDep := cyclonedx.Dependency{Ref: dep.Ref}
		if dep.Dependencies != nil {
			for _, depRef := range *dep.Dependencies {
				if !excludeRefs.Exists(depRef) {
					if filteredDep.Dependencies == nil {
						filteredDep.Dependencies = &[]string{}
					}
					*filteredDep.Dependencies = append(*filteredDep.Dependencies, depRef)
				}
			}
		}
		filteredDependencies = append(filteredDependencies, filteredDep)
	}
	return &filteredDependencies
}

// UnknownLicenseKey is the key Xray gives a component whose license it does not know.
const UnknownLicenseKey = "Unknown"

// ScanLicenseToCycloneDx maps an Xray license key/name to a CycloneDX license.
// CycloneDX allows only one of ID or Name, not both, and only an SPDX license
// identifier as ID. A custom SPDX reference (LicenseRef-..., DocumentRef-...)
// and Xray's "Unknown" are not identifiers, so they are written as the Name,
// keeping the key itself so that LicenseKey reads it back.
func ScanLicenseToCycloneDx(key, name string) *cyclonedx.License {
	if key != "" && isNonSpdxLicenseKey(key) {
		return &cyclonedx.License{Name: key}
	}
	if key != "" {
		return &cyclonedx.License{ID: key}
	}
	return &cyclonedx.License{Name: name}
}

// LicenseKey returns the Xray license key a CycloneDX license was written from
// by ScanLicenseToCycloneDx: its ID, or a custom SPDX reference or "Unknown"
// kept as its Name. It returns "" for a license known only by a free-text name.
func LicenseKey(license *cyclonedx.License) string {
	if license == nil {
		return ""
	}
	if license.ID != "" {
		return license.ID
	}
	if isNonSpdxLicenseKey(license.Name) {
		return license.Name
	}
	return ""
}

// isNonSpdxLicenseKey reports whether key is an Xray license key that the
// CycloneDX schema does not accept as a license ID: an SPDX reference to a
// license outside the SPDX License List, or Xray's "Unknown".
func isNonSpdxLicenseKey(key string) bool {
	return key == UnknownLicenseKey || strings.HasPrefix(key, "LicenseRef-") || strings.HasPrefix(key, "DocumentRef-")
}

func AttachLicenseToComponent(component *cyclonedx.Component, license cyclonedx.LicenseChoice) {
	if component.Licenses == nil {
		component.Licenses = &cyclonedx.Licenses{}
	}
	// Check if the license already exists in the component
	if hasLicense(*component, licenseIdentifier(license.License)) {
		// The license already exists, no need to add it again
		return
	}
	// Create a new license and add it to the component
	*component.Licenses = append(*component.Licenses, license)
}

func licenseIdentifier(license *cyclonedx.License) string {
	if license == nil {
		return ""
	}
	if license.ID != "" {
		return license.ID
	}
	return license.Name
}

func hasLicense(component cyclonedx.Component, licenseId string) bool {
	if licenseId == "" || component.Licenses == nil || len(*component.Licenses) == 0 {
		return false
	}
	for _, license := range *component.Licenses {
		if license.License != nil && licenseIdentifier(license.License) == licenseId {
			return true
		}
	}
	return false
}

func AttachEvidenceOccurrenceToComponent(component *cyclonedx.Component, evidenceOccurrence cyclonedx.EvidenceOccurrence) {
	if component.Evidence == nil {
		component.Evidence = &cyclonedx.Evidence{}
	}
	if component.Evidence.Occurrences == nil {
		component.Evidence.Occurrences = &[]cyclonedx.EvidenceOccurrence{}
	}
	// Add the path as an occurrence
	*component.Evidence.Occurrences = append(*component.Evidence.Occurrences, evidenceOccurrence)
}

func AttachComponentAffects(issue *cyclonedx.Vulnerability, affectedComponent cyclonedx.Component, affectsGenerator func(affectedComponent cyclonedx.Component) cyclonedx.Affects, relatedProperties ...cyclonedx.Property) {
	if !HasImpactedAffects(*issue, affectedComponent) {
		// The affected component is not in the vulnerability, Add the affected component to the vulnerability
		if issue.Affects == nil {
			issue.Affects = &[]cyclonedx.Affects{}
		}
		*issue.Affects = append(*issue.Affects, affectsGenerator(affectedComponent))
	}
	if len(relatedProperties) == 0 {
		// No properties to add
		return
	}
	// Add the properties to the vulnerability
	issue.Properties = AppendProperties(issue.Properties, relatedProperties...)
}

func HasImpactedAffects(vulnerability cyclonedx.Vulnerability, affectedComponent cyclonedx.Component) bool {
	if vulnerability.Affects == nil {
		return false
	}
	for _, affected := range *vulnerability.Affects {
		if affected.Ref == affectedComponent.BOMRef {
			return true
		}
	}
	return false
}

// CloneVulnerability returns a copy of v with slice fields deep-copied so mutations (e.g. appending affects) do not alias the source.
func CloneVulnerability(v cyclonedx.Vulnerability) cyclonedx.Vulnerability {
	out := v
	if v.Affects != nil {
		affects := make([]cyclonedx.Affects, len(*v.Affects))
		for i, a := range *v.Affects {
			affects[i] = a
			if a.Range != nil {
				rng := make([]cyclonedx.AffectedVersions, len(*a.Range))
				copy(rng, *a.Range)
				affects[i].Range = &rng
			}
		}
		out.Affects = &affects
	}
	if v.Properties != nil {
		props := make([]cyclonedx.Property, len(*v.Properties))
		copy(props, *v.Properties)
		out.Properties = &props
	}
	if v.Ratings != nil {
		ratings := make([]cyclonedx.VulnerabilityRating, len(*v.Ratings))
		copy(ratings, *v.Ratings)
		out.Ratings = &ratings
	}
	return out
}

func CreateScaImpactedAffects(impactedPackageComponent cyclonedx.Component, fixedVersions []string) (affect cyclonedx.Affects) {
	_, impactedPackageVersion, _ := techutils.SplitPackageURL(impactedPackageComponent.PackageURL)
	affect = cyclonedx.Affects{
		Ref:   impactedPackageComponent.BOMRef,
		Range: &[]cyclonedx.AffectedVersions{},
	}
	// Affected version
	AppendAffectedVersionsIfNotExists(&affect, cyclonedx.AffectedVersions{
		Version: impactedPackageVersion,
		Status:  cyclonedx.VulnerabilityStatusAffected,
	})
	// Fixed versions
	for _, fixedVersion := range fixedVersions {
		AppendAffectedVersionsIfNotExists(&affect, cyclonedx.AffectedVersions{
			Version: fixedVersion,
			Status:  cyclonedx.VulnerabilityStatusNotAffected,
		})
	}
	return
}

func AppendAffectedVersionsIfNotExists(affect *cyclonedx.Affects, affectedVersions ...cyclonedx.AffectedVersions) {
	if affect.Range == nil {
		affect.Range = &[]cyclonedx.AffectedVersions{}
	}
	// Validate that the affected version does not already exist in the affected versions
	for _, newAffectedVersion := range affectedVersions {
		if newAffectedVersion.Version == "" {
			continue
		}
		exists := false
		for _, existingAffectedVersion := range *affect.Range {
			if existingAffectedVersion.Version == newAffectedVersion.Version {
				exists = true
				break
			}
		}
		if !exists {
			*affect.Range = append(*affect.Range, newAffectedVersion)
		}
	}
}

type CdxVulnerabilityParams struct {
	Ref         string
	ID          string
	Details     string
	Description string
	Service     *cyclonedx.Service
	CWE         []string
	References  []string
	Ratings     []cyclonedx.VulnerabilityRating
}

// Returns the index of the vulnerability in the BOM
func GetOrCreateScaIssue(destination *cyclonedx.BOM, params CdxVulnerabilityParams, properties ...cyclonedx.Property) (scaVulnerability *cyclonedx.Vulnerability) {
	if scaVulnerability = SearchVulnerabilityByRef(destination, params.Ref); scaVulnerability != nil {
		// The vulnerability already exists, update the ratings with the applicable status and attach properties if needed
		updateOrAppendVulnerabilitiesRatings(scaVulnerability, params.Ratings...)
		scaVulnerability.Properties = AppendProperties(scaVulnerability.Properties, properties...)
		return scaVulnerability
	}
	// Create a new SCA vulnerability, add it to the BOM
	if destination.Vulnerabilities == nil {
		destination.Vulnerabilities = &[]cyclonedx.Vulnerability{}
	}
	vulnerability := CreateBaseVulnerability(params, properties...)
	*destination.Vulnerabilities = append(*destination.Vulnerabilities, vulnerability)
	return &(*destination.Vulnerabilities)[len(*destination.Vulnerabilities)-1]
}

func CreateBaseVulnerability(params CdxVulnerabilityParams, properties ...cyclonedx.Property) cyclonedx.Vulnerability {
	var source *cyclonedx.Source
	if params.Service != nil {
		source = &cyclonedx.Source{
			Name: params.Service.Name,
		}
	}
	var ratings *[]cyclonedx.VulnerabilityRating
	if len(params.Ratings) > 0 {
		ratings = &params.Ratings
	}
	vuln := cyclonedx.Vulnerability{
		BOMRef:      params.Ref,
		ID:          params.ID,
		Source:      source,
		CWEs:        convertCweToCycloneDx(params.CWE),
		Description: params.Description,
		Detail:      params.Details,
		Ratings:     ratings,
		Advisories:  getAdvisories(params.References),
	}
	vuln.Properties = AppendProperties(vuln.Properties, properties...)
	return vuln
}

// getAdvisories maps the vulnerability's reference URLs to CycloneDX advisories.
// They are not CycloneDX vulnerability references: a reference names the same
// vulnerability under another identifier, and the schema requires its id, which
// a URL alone does not give. An advisory needs only the URL.
func getAdvisories(references []string) *[]cyclonedx.Advisory {
	if len(references) == 0 {
		return nil
	}
	advisories := []cyclonedx.Advisory{}
	for _, ref := range references {
		if ref == "" {
			continue
		}
		advisories = append(advisories, cyclonedx.Advisory{URL: ref})
	}
	if len(advisories) == 0 {
		// no valid references were found
		return nil
	}
	return &advisories
}

func convertCweToCycloneDx(cwe []string) (cweList *[]int) {
	if len(cwe) == 0 {
		return nil
	}
	cweList = &[]int{}
	for _, cweId := range cwe {
		if cweInt, isSupportedCwe := extractCWENumber(cweId); !isSupportedCwe {
			log.Warn("Failed to parse CWE ID: ", cweId)
			continue
		} else {
			*cweList = append(*cweList, cweInt)
		}
	}
	return
}

func extractCWENumber(cweId string) (cweInt int, isSupportedCwe bool) {
	matches := cweSupportedPattern.FindStringSubmatch(cweId)
	if len(matches) < 2 {
		// No CWE id found
		return 0, false
	}
	cweID, err := strconv.Atoi(matches[1])
	return cweID, err == nil
}

func updateOrAppendVulnerabilitiesRatings(vulnerability *cyclonedx.Vulnerability, ratings ...cyclonedx.VulnerabilityRating) {
	if vulnerability == nil {
		return
	}
	// Check if the ratings already exist in the vulnerability
	for _, rating := range ratings {
		if existingRating := SearchRating(vulnerability.Ratings, rating.Method, rating.Source); existingRating != nil {
			// The rating already exists, update it
			if rating.Source != nil {
				existingRating.Source = rating.Source
			}
			if rating.Score != nil {
				existingRating.Score = rating.Score
			}
			if rating.Vector != "" {
				existingRating.Vector = rating.Vector
			}
			existingRating.Severity = rating.Severity
			continue
		}
		if vulnerability.Ratings == nil {
			vulnerability.Ratings = &[]cyclonedx.VulnerabilityRating{}
		}
		// The rating does not exist, append it to the vulnerability
		*vulnerability.Ratings = append(*vulnerability.Ratings, rating)
	}
}

func SearchRating(ratings *[]cyclonedx.VulnerabilityRating, method cyclonedx.ScoringMethod, sources ...*cyclonedx.Source) *cyclonedx.VulnerabilityRating {
	if ratings == nil || len(*ratings) == 0 {
		return nil
	}
	actualSources := []*cyclonedx.Source{}
	for _, source := range sources {
		if source != nil && source.Name != "" {
			actualSources = append(actualSources, source)
		}
	}
	for i := range *ratings {
		if (*ratings)[i].Method != method {
			continue // Skip if the method does not match
		}
		// If no sources are provided, return the first matching rating with the method
		if len(actualSources) == 0 {
			return &(*ratings)[i]
		}
		for _, source := range actualSources {
			// If the rating's source matches the provided source, return the rating
			if (*ratings)[i].Source != nil && source.Name == (*ratings)[i].Source.Name {
				// If the rating's source matches the provided source, return the rating
				return &(*ratings)[i]
			}
		}
	}
	return nil
}

func SearchVulnerabilityByRef(destination *cyclonedx.BOM, ref string) *cyclonedx.Vulnerability {
	if destination == nil || destination.Vulnerabilities == nil {
		return nil
	}
	for i := range *destination.Vulnerabilities {
		if (*destination.Vulnerabilities)[i].BOMRef == ref {
			return &(*destination.Vulnerabilities)[i]
		}
	}

	return nil
}

func GetSerialNumber(id string) string {
	if id == "" {
		id = uuid.New().String()
	}
	return fmt.Sprintf("urn:uuid:%s", id)
}

func AddServiceToBomIfNotExists(bom *cyclonedx.BOM, service cyclonedx.Service) {
	if SearchForServiceByName(bom, service.Name) != nil || bom == nil {
		return // Service already exists
	}
	// Add the service to the BOM
	if bom.Metadata == nil {
		bom.Metadata = &cyclonedx.Metadata{}
	}
	if bom.Metadata.Tools == nil {
		bom.Metadata.Tools = &cyclonedx.ToolsChoice{}
	}
	if bom.Metadata.Tools.Services == nil {
		bom.Metadata.Tools.Services = &[]cyclonedx.Service{}
	}
	*bom.Metadata.Tools.Services = append(*bom.Metadata.Tools.Services, service)
}

func SearchForServiceByName(bom *cyclonedx.BOM, serviceName string) *cyclonedx.Service {
	if bom == nil || bom.Metadata == nil || bom.Metadata.Tools == nil || bom.Metadata.Tools.Services == nil {
		return nil
	}
	for i := range *bom.Metadata.Tools.Services {
		if (*bom.Metadata.Tools.Services)[i].Name == serviceName {
			return &(*bom.Metadata.Tools.Services)[i]
		}
	}
	return nil
}

func AppendComponents(bom *cyclonedx.BOM, components *[]cyclonedx.Component) {
	if bom == nil || components == nil || len(*components) == 0 {
		return
	}
	if bom.Components == nil {
		bom.Components = &[]cyclonedx.Component{}
	}
	for _, component := range *components {
		if SearchComponentByRef(bom.Components, component.BOMRef) != nil {
			// The component already exists, skip it
			continue
		}
		*bom.Components = append(*bom.Components, component)
	}
}

func AppendDependencies(bom *cyclonedx.BOM, dependencies *[]cyclonedx.Dependency) {
	if bom == nil || dependencies == nil || len(*dependencies) == 0 {
		return
	}
	if bom.Dependencies == nil {
		bom.Dependencies = &[]cyclonedx.Dependency{}
	}
	for _, dependency := range *dependencies {
		if dependency.Dependencies == nil || len(*dependency.Dependencies) == 0 {
			// The dependency entry has no dependencies, skip it
			continue
		}
		existingDependency := SearchDependencyEntry(bom.Dependencies, dependency.Ref)
		if existingDependency == nil {
			// The dependency does not exist, add it to the BOM
			*bom.Dependencies = append(*bom.Dependencies, dependency)
			continue
		}
		// If the dependency already exists, we need to update its dependencies
		for _, depRef := range *dependency.Dependencies {
			if !slices.Contains(*existingDependency.Dependencies, depRef) {
				// The dependency reference does not exist in the existing dependency, add it
				if existingDependency.Dependencies == nil {
					existingDependency.Dependencies = &[]string{}
				}
				*existingDependency.Dependencies = append(*existingDependency.Dependencies, depRef)
			}
		}
	}
}

// ExtractPackageVersionKeys builds the list of package identities (type/namespace/name/version) for every
// component in the BOM that has a package URL, for use with Catalog APIs that require an explicit package list.
func ExtractPackageVersionKeys(bom *cyclonedx.BOM) (packages []xrayutils.PackageVersionKey) {
	if bom == nil || bom.Components == nil {
		return
	}
	for _, component := range *bom.Components {
		if component.PackageURL == "" {
			continue
		}
		packageType, namespace, name, version, _ := techutils.SplitPackageUrlWithQualifiers(component.PackageURL)
		packages = append(packages, xrayutils.PackageVersionKey{
			Type:      packageType,
			Namespace: namespace,
			Name:      name,
			Version:   version,
			Ecosystem: xrayutils.GenericEcosystem,
		})
	}
	return
}
