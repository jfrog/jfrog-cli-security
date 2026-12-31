package results

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/jfrog/gofrog/datastructures"
	jfrogappsconfig "github.com/jfrog/jfrog-apps-config/go"
	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-cli-security/utils/formats/violationutils"
	"github.com/jfrog/jfrog-cli-security/utils/jasutils"
	"github.com/jfrog/jfrog-cli-security/utils/techutils"
	clientutils "github.com/jfrog/jfrog-client-go/utils"
	"github.com/jfrog/jfrog-client-go/utils/log"
	"github.com/jfrog/jfrog-client-go/xray/services"
	xrayApi "github.com/jfrog/jfrog-client-go/xray/services/utils"
	xscServices "github.com/jfrog/jfrog-client-go/xsc/services"
	"github.com/owenrumney/go-sarif/v3/pkg/report/v210/sarif"
)

const (
	CmdStepSbom               = "SBOM Generation"
	CmdStepSca                = "SCA Scan"
	CmdStepContextualAnalysis = "Contextual Analysis Enrichment"
	CmdStepIaC                = "IaC Scan"
	CmdStepServices           = "Services Scan"
	CmdStepSecrets            = "Secret Detection Scan"
	CmdStepSast               = "Static Application Security Testing (SAST)"
	CmdStepMaliciousCode      = "Malicious Code"
	CmdStepViolations         = "Violations Reporting"
)

type SecurityCommandStep string

// SecurityCommandResults is a struct that holds the results of a security scan/audit command.
type SecurityCommandResults struct {
	errorsMutex  sync.Mutex `json:"-"`
	targetsMutex sync.Mutex `json:"-"`
	// General fields describing the command metadata
	ResultsMetaData
	// Results for each target in the command
	Targets []*TargetResults `json:"targets"`
	// Policy violations found in the command
	Violations           *violationutils.Violations `json:"violations,omitempty"`
	ViolationsStatusCode *int                       `json:"violations_status_code,omitempty"`
}

type ResultsMetaData struct {
	// MultiScanId is a unique identifier that is used to group multiple scans together.
	MultiScanId string `json:"multi_scan_id,omitempty"`
	XrayVersion string `json:"xray_version"`
	XscVersion  string `json:"xsc_version,omitempty"`
	// The Analyzer Manager version that ran, when JAS scans were performed.
	AnalyzerManagerVersion string                         `json:"analyzer_manager_version,omitempty"`
	Entitlements           Entitlements                   `json:"entitlements"`
	SecretValidation       bool                           `json:"secret_validation"`
	CmdType                utils.CommandType              `json:"command_type"`
	ResultContext          ResultContext                  `json:"result_context"`
	GitContext             *xscServices.XscGitInfoContext `json:"git_context,omitempty"`
	StartTime              time.Time                      `json:"start_time"`
	ResultsPlatformUrl     string                         `json:"results_platform_url,omitempty"`
	AllowPartialResults    bool                           `json:"allow_partial_results,omitempty"`
	UploadedArtifactPath   string                         `json:"uploaded_artifact_path,omitempty"`
	// GeneralError that occurred during the command execution
	GeneralErrors []SkippableError `json:"general_errors,omitempty"`
}

func (rm *ResultsMetaData) GetAllErrors() (allErrors []SkippableError) {
	return append(allErrors, rm.GeneralErrors...)
}

func (rm *ResultsMetaData) GetNotSkippedErrors() (notSkippedErrors []error) {
	for _, generalError := range rm.GetAllErrors() {
		if generalError.Skip {
			continue
		}
		notSkippedErrors = append(notSkippedErrors, generalError.ActualError)
	}
	return notSkippedErrors
}

type SkippableError struct {
	ActualError error `json:"error"`
	Skip        bool  `json:"skip"`
}
type Entitlements struct {
	Jas              bool `json:"jas"`
	SnippetDetection bool `json:"snippet_detection"`
	// TransitiveContextualAnalysisEnabled is the internal gate for fetching indirect CVE contextual (reachability)
	// paths from Catalog: reflects the transitive_contextual_analysis entitlement (or its absence, including a
	// failed check). Not part of the scan's output metadata, so it's never serialized.
	TransitiveContextualAnalysisEnabled bool `json:"-"`
}

// We have three types of results: vulnerabilities, violations and licenses.
// If the user provides a violation context (watches, repo_path, project_key, git_repo_key) the results will only include violations.
// If the user provides a violation context and requests vulnerabilities, the results will include both vulnerabilities and violations.
// If the user doesn't provide a violation context, the results will include vulnerabilities.
// Only one (Resource) field can be provided at a time.
// License information can be provided in all cases if requested.
type ResultContext struct {
	// If watches are provided, the scan will be performed only with the provided watches.
	Watches []string `json:"watches,omitempty"`
	// (Resource) If repo_path is provided, the scan will be performed on the repository's watches.
	RepoPath string `json:"repo_path,omitempty"`
	// (Resource) If projectKey is provided we will fetch the watches defined on the project.
	ProjectKey string `json:"project_key,omitempty"`
	// (Resource) If gitRepository is provided we will fetch the watches defined on the git repository.
	GitRepoHttpsCloneUrl string `json:"git_repo_key,omitempty"`
	// (Resource) Optional workspace name used together with GitRepoHttpsCloneUrl when fetching the config profile from the platform.
	WorkspaceName string `json:"workspace_name,omitempty"`
	// If non of the above is provided or requested, the results will include vulnerabilities
	IncludeVulnerabilities bool `json:"include_vulnerabilities"`
	// If requested, the results will include licenses
	IncludeLicenses bool `json:"include_licenses"`
	// If requested, the results will include sbom
	IncludeSbom bool `json:"include_sbom,omitempty"`
	// If requested, the results will include the CBOM (cryptographic bill of materials) information
	IncludeCryptoPosture bool `json:"include_crypto_posture,omitempty"`
	// If requested, the results will include snippet detection
	IncludeSnippetDetection bool `json:"include_snippet_detection,omitempty"`
	// The active watches defined on the project_key and git_repository values above that were fetched from the platform
	PlatformWatches *xrayApi.ResourcesWatchesBody `json:"platform_watches,omitempty"`
}

func (rc *ResultContext) HasViolationContext() bool {
	return len(rc.Watches) > 0 || len(rc.GitRepoHttpsCloneUrl) > 0 || len(rc.ProjectKey) > 0 || len(rc.RepoPath) > 0
}

type ResultsStatus struct {
	// When adding a new scan status field here, also add a corresponding branch in GetExecutedScanTypes below.
	SbomScanStatusCode           *int `json:"sbom,omitempty"`
	ScaScanStatusCode            *int `json:"sca,omitempty"`
	ContextualAnalysisStatusCode *int `json:"contextual_analysis,omitempty"`
	SecretsScanStatusCode        *int `json:"secrets,omitempty"`
	IacScanStatusCode            *int `json:"iac,omitempty"`
	ServicesScanStatusCode       *int `json:"services,omitempty"`
	SastScanStatusCode           *int `json:"sast,omitempty"`
	MaliciousScanStatusCode      *int `json:"malicious_code,omitempty"`
	ViolationsStatusCode         *int `json:"violations,omitempty"`
}

func (r ResultsStatus) GetExecutedScanTypes() []utils.SubScanType {
	var scanTypes []utils.SubScanType
	if r.ScaScanStatusCode != nil {
		scanTypes = append(scanTypes, utils.ScaScan)
	}
	if r.ContextualAnalysisStatusCode != nil {
		scanTypes = append(scanTypes, utils.ContextualAnalysisScan)
	}
	if r.SecretsScanStatusCode != nil {
		scanTypes = append(scanTypes, utils.SecretsScan)
	}
	if r.ServicesScanStatusCode != nil {
		scanTypes = append(scanTypes, utils.ServicesScan)
	}
	if r.IacScanStatusCode != nil {
		scanTypes = append(scanTypes, utils.IacScan)
	}
	if r.SastScanStatusCode != nil {
		scanTypes = append(scanTypes, utils.SastScan)
	}
	return scanTypes
}

func (status *ResultsStatus) IsScanFailed(step SecurityCommandStep) bool {
	switch step {
	case CmdStepSbom:
		return isScanFailed(status.SbomScanStatusCode)
	case CmdStepSca:
		return isScanFailed(status.ScaScanStatusCode)
	case CmdStepContextualAnalysis:
		return isScanFailed(status.ContextualAnalysisStatusCode)
	case CmdStepSecrets:
		return isScanFailed(status.SecretsScanStatusCode)
	case CmdStepIaC:
		return isScanFailed(status.IacScanStatusCode)
	case CmdStepServices:
		return isScanFailed(status.ServicesScanStatusCode)
	case CmdStepSast:
		return isScanFailed(status.SastScanStatusCode)
	case CmdStepMaliciousCode:
		return isScanFailed(status.MaliciousScanStatusCode)
	case CmdStepViolations:
		return isScanFailed(status.ViolationsStatusCode)
	}
	return false
}

func isScanFailed(statusCode *int) bool {
	return statusCode != nil && *statusCode != 0
}

func (status *ResultsStatus) UpdateStatus(step SecurityCommandStep, statusCode *int) {
	switch step {
	case CmdStepSbom:
		if shouldUpdateStatus(status.SbomScanStatusCode, statusCode) {
			status.SbomScanStatusCode = statusCode
		}
	case CmdStepSca:
		if shouldUpdateStatus(status.ScaScanStatusCode, statusCode) {
			status.ScaScanStatusCode = statusCode
		}
	case CmdStepContextualAnalysis:
		if shouldUpdateStatus(status.ContextualAnalysisStatusCode, statusCode) {
			status.ContextualAnalysisStatusCode = statusCode
		}
	case CmdStepSecrets:
		if shouldUpdateStatus(status.SecretsScanStatusCode, statusCode) {
			status.SecretsScanStatusCode = statusCode
		}
	case CmdStepServices:
		if shouldUpdateStatus(status.ServicesScanStatusCode, statusCode) {
			status.ServicesScanStatusCode = statusCode
		}
	case CmdStepIaC:
		if shouldUpdateStatus(status.IacScanStatusCode, statusCode) {
			status.IacScanStatusCode = statusCode
		}
	case CmdStepSast:
		if shouldUpdateStatus(status.SastScanStatusCode, statusCode) {
			status.SastScanStatusCode = statusCode
		}
	case CmdStepMaliciousCode:
		if shouldUpdateStatus(status.MaliciousScanStatusCode, statusCode) {
			status.MaliciousScanStatusCode = statusCode
		}
	case CmdStepViolations:
		if shouldUpdateStatus(status.ViolationsStatusCode, statusCode) {
			status.ViolationsStatusCode = statusCode
		}
	}
}

// We only care to update the status if it's the first time we see it or if status is 0 (completed) and the new status is not (failed)
func shouldUpdateStatus(currentStatus, newStatus *int) bool {
	if currentStatus == nil || (*currentStatus == 0 && newStatus != nil) {
		return true
	}
	return false
}

type TargetResults struct {
	ScanTarget
	// All scan results for the target
	ScaResults *ScaScanResults  `json:"sca_scans,omitempty"`
	JasResults *JasScansResults `json:"jas_scans,omitempty"`
	// CBOM (cryptographic bill of materials) information of the target
	CbomResults   *CbomScanResults `json:"cbom_scans,omitempty"`
	ResultsStatus ResultsStatus    `json:"status,omitempty"`
	// Errors that occurred during the scans
	TargetErrors []SkippableError `json:"errors,omitempty"`
	errorsMutex  sync.Mutex       `json:"-"`
}

type ScaScanResults struct {
	// Metadata about the scan
	Descriptors           []string `json:"descriptors,omitempty"`
	IsMultipleRootProject *bool    `json:"is_multiple_root_project,omitempty"`
	// Sca scan results
	DeprecatedXrayResults []services.ScanResponse `json:"xray_scan,omitempty"`
	// Sbom (potentially, with enriched components and CVE Vulnerabilities) of the target
	Sbom *cyclonedx.BOM `json:"sbom,omitempty"`
}

type JasScansResults struct {
	JasVulnerabilities       JasScanResults `json:"jas_vulnerabilities,omitempty"`
	JasViolations            JasScanResults `json:"jas_violations,omitempty"`
	ApplicabilityScanResults []*sarif.Run   `json:"contextual_analysis,omitempty"`
}

type JasScanResults struct {
	SecretsScanResults   []*sarif.Run `json:"secrets,omitempty"`
	IacScanResults       []*sarif.Run `json:"iac,omitempty"`
	ServicesScanResults  []*sarif.Run `json:"services,omitempty"`
	SastScanResults      []*sarif.Run `json:"sast,omitempty"`
	MaliciousScanResults []*sarif.Run `json:"malicious_code,omitempty"`
}

type ScanTarget struct {
	// Physical location of the target: Working directory (audit) / binary to scan (scan / docker scan)
	Target string `json:"target,omitempty"`
	// Optional field to provide the include patterns of the target
	Include []string `json:"include,omitempty"`
	// Optional field to provide the exclude patterns of the target
	Exclude []string `json:"exclude,omitempty"`
	// Logical name of the target (build name / module name / docker image name...)
	Name string `json:"name,omitempty"`
	// Technologies detected or assigned for this target
	Technologies []techutils.Technology `json:"technologies,omitempty"`
	// Optional field to provide the deprecated apps config module for the target
	DeprecatedAppsConfigModule *jfrogappsconfig.Module `json:"deprecated_apps_config_module,omitempty"`
	// Optional field to provide the central config modules for the target
	CentralConfigModules []xscServices.Module `json:"central_config_modules,omitempty"`
}

func (st ScanTarget) DetectedTechnologies() []techutils.Technology {
	seen := datastructures.MakeSet[techutils.Technology]()
	technologies := make([]techutils.Technology, 0, len(st.Technologies))
	for _, tech := range st.Technologies {
		if tech == techutils.NoTech || seen.Exists(tech) {
			continue
		}
		seen.Add(tech)
		technologies = append(technologies, tech)
	}
	return technologies
}

func (st ScanTarget) HasTechnology(tech techutils.Technology) bool {
	for _, t := range st.Technologies {
		if t == tech {
			return true
		}
	}
	return false
}

func (st ScanTarget) String() (str string) {
	if len(st.Include) > 0 {
		relativePaths := []string{}
		for _, path := range st.Include {
			relativePaths = append(relativePaths, utils.GetRelativePath(path, st.Target))
		}
		str = fmt.Sprintf("%s {%s}", st.Target, strings.Join(relativePaths, ", "))
	} else {
		str = st.Target
	}
	if st.Name != "" {
		// If project name is provided, use it instead of the target path
		str = st.Name
	}
	seenTechnologies := datastructures.MakeSet[string]()
	formalTechnologies := make([]string, 0, len(st.Technologies))
	for _, tech := range st.Technologies {
		if tech == techutils.NoTech {
			continue
		}
		formal := tech.ToFormal()
		if seenTechnologies.Exists(formal) {
			continue
		}
		seenTechnologies.Add(formal)
		formalTechnologies = append(formalTechnologies, formal)
	}
	if len(formalTechnologies) == 0 {
		str += " [unknown]"
	} else {
		str += fmt.Sprintf(" [%s]", strings.Join(formalTechnologies, ", "))
	}
	return
}

func (st ScanTarget) IsScanRequestedByCentralConfig(scanType utils.SubScanType) *bool {
	if len(st.CentralConfigModules) == 0 {
		return nil
	}
	for _, module := range st.CentralConfigModules {
		switch scanType {
		case utils.ScaScan:
			if module.ScanConfig.ScaScannerConfig.EnableScaScan {
				return utils.NewBoolPtr(true)
			}
		case utils.ContextualAnalysisScan:
			if module.ScanConfig.ContextualAnalysisScannerConfig.EnableCaScan && module.ScanConfig.ScaScannerConfig.EnableScaScan {
				return utils.NewBoolPtr(true)
			}
		case utils.IacScan:
			if module.ScanConfig.IacScannerConfig.EnableIacScan {
				return utils.NewBoolPtr(true)
			}
		case utils.ServicesScan:
			if module.ScanConfig.ServicesScannerConfig.EnableServicesScan {
				return utils.NewBoolPtr(true)
			}
		case utils.SecretsScan:
			if module.ScanConfig.SecretsScannerConfig.EnableSecretsScan {
				return utils.NewBoolPtr(true)
			}
		case utils.SastScan:
			if module.ScanConfig.SastScannerConfig.EnableSastScan {
				return utils.NewBoolPtr(true)
			}
		default:
			return utils.NewBoolPtr(false)
		}
	}
	return utils.NewBoolPtr(false)
}

func (st ScanTarget) ShouldValidateSecrets(cliRequested bool) bool {
	if len(st.CentralConfigModules) > 0 {
		for _, module := range st.CentralConfigModules {
			cfg := module.ScanConfig.SecretsScannerConfig
			if cfg.EnableSecretsScan && cfg.ValidateSecrets {
				return true
			}
		}
		return false
	}
	return cliRequested
}

func (st ScanTarget) GetCentralConfigSastExcludeRules() []string {
	excludeRules := datastructures.MakeSet[string]()
	for _, module := range st.CentralConfigModules {
		excludeRules.AddElements(module.ScanConfig.SastScannerConfig.ExcludeRules...)
	}
	return excludeRules.ToSlice()
}

func (st ScanTarget) GetCentralConfigExclusions(scanType utils.SubScanType) []string {
	exclusions := datastructures.MakeSet[string]()
	for _, module := range st.CentralConfigModules {
		// Always add the general exclude patterns from the module
		exclusions.AddElements(module.ExcludePatterns...)
		// Add the exclude patterns for the specific scan type
		switch scanType {
		case utils.ScaScan:
			exclusions.AddElements(module.ScanConfig.ScaScannerConfig.ExcludePatterns...)
		case utils.ContextualAnalysisScan:
			exclusions.AddElements(module.ScanConfig.ContextualAnalysisScannerConfig.ExcludePatterns...)
		case utils.IacScan:
			exclusions.AddElements(module.ScanConfig.IacScannerConfig.ExcludePatterns...)
		case utils.ServicesScan:
			exclusions.AddElements(module.ScanConfig.ServicesScannerConfig.ExcludePatterns...)
		case utils.SecretsScan:
			exclusions.AddElements(module.ScanConfig.SecretsScannerConfig.ExcludePatterns...)
		case utils.SastScan:
			exclusions.AddElements(module.ScanConfig.SastScannerConfig.ExcludePatterns...)
		}
	}
	return exclusions.ToSlice()
}

func (st ScanTarget) GetDeprecatedAppsConfigModuleExclusions(scanType jasutils.JasScanType) []string {
	if st.DeprecatedAppsConfigModule == nil {
		return nil
	}
	exclusions := datastructures.MakeSet[string]()
	exclusions.AddElements(st.DeprecatedAppsConfigModule.ExcludePatterns...)
	switch scanType {
	case jasutils.Secrets:
		if st.DeprecatedAppsConfigModule.Scanners.Secrets != nil {
			exclusions.AddElements(st.DeprecatedAppsConfigModule.Scanners.Secrets.ExcludePatterns...)
		}
	case jasutils.Sast:
		if st.DeprecatedAppsConfigModule.Scanners.Sast != nil {
			exclusions.AddElements(st.DeprecatedAppsConfigModule.Scanners.Sast.ExcludePatterns...)
		}
	case jasutils.IaC:
		if st.DeprecatedAppsConfigModule.Scanners.Iac != nil {
			exclusions.AddElements(st.DeprecatedAppsConfigModule.Scanners.Iac.ExcludePatterns...)
		}
	}
	return exclusions.ToSlice()
}

func NewCommandResults(cmdType utils.CommandType) *SecurityCommandResults {
	return &SecurityCommandResults{ResultsMetaData: ResultsMetaData{CmdType: cmdType, StartTime: time.Now()}, targetsMutex: sync.Mutex{}, errorsMutex: sync.Mutex{}}
}

// SetStartTime records when the scan started. A zero time is ignored so a failed or skipped scan will not update the start time.
func (r *SecurityCommandResults) SetStartTime(startTime time.Time) *SecurityCommandResults {
	if !startTime.IsZero() {
		r.StartTime = startTime
	}
	return r
}

func (r *SecurityCommandResults) SetXrayVersion(xrayVersion string) *SecurityCommandResults {
	r.XrayVersion = xrayVersion
	return r
}

func (r *SecurityCommandResults) SetXscVersion(xscVersion string) *SecurityCommandResults {
	r.XscVersion = xscVersion
	return r
}

func (r *SecurityCommandResults) SetAnalyzerManagerVersion(analyzerManagerVersion string) *SecurityCommandResults {
	r.AnalyzerManagerVersion = analyzerManagerVersion
	return r
}

func (r *SecurityCommandResults) SetEntitledForJas(entitledForJas bool) *SecurityCommandResults {
	r.Entitlements.Jas = entitledForJas
	return r
}

// FinalizeEnrichedSbomsWithApplicability merges JAS contextual-analysis data into each target's canonical enriched SBOM.
func (r *SecurityCommandResults) FinalizeEnrichedSbomsWithApplicability() (err error) {
	for _, target := range r.Targets {
		if target.ScaResults == nil || target.ScaResults.Sbom == nil || target.JasResults == nil {
			continue
		}
		if e := EnrichSbomWithApplicability(target.ScaResults.Sbom, r.Entitlements.Jas, target.JasResults.ApplicabilityScanResults); e != nil {
			err = errors.Join(err, e)
		}
	}
	return
}

func (r *SecurityCommandResults) SetEntitledForSnippetDetection(entitledForSnippetDetection bool) *SecurityCommandResults {
	r.Entitlements.SnippetDetection = entitledForSnippetDetection
	return r
}

// SetTransitiveContextualAnalysisEnabled records the internal gate for fetching indirect CVE contextual
// (reachability) paths from Catalog. This is not part of the scan's output metadata.
func (r *SecurityCommandResults) SetTransitiveContextualAnalysisEnabled(enabled bool) *SecurityCommandResults {
	r.Entitlements.TransitiveContextualAnalysisEnabled = enabled
	return r
}

// IsTransitiveContextualAnalysisEnabled reports the internal gate set by SetTransitiveContextualAnalysisEnabled.
func (r *SecurityCommandResults) IsTransitiveContextualAnalysisEnabled() bool {
	return r.Entitlements.TransitiveContextualAnalysisEnabled
}

func (r *SecurityCommandResults) SetSecretValidation(secretValidation bool) *SecurityCommandResults {
	r.SecretValidation = secretValidation
	return r
}

func (r *SecurityCommandResults) IsJASRequested(requestedScans ...utils.SubScanType) bool {
	return utils.IsScanRequested(r.CmdType, utils.ContextualAnalysisScan, r.IsScanRequestedByCentralConfig(utils.ContextualAnalysisScan), requestedScans...) ||
		utils.IsScanRequested(r.CmdType, utils.SecretsScan, r.IsScanRequestedByCentralConfig(utils.SecretsScan), requestedScans...) ||
		utils.IsScanRequested(r.CmdType, utils.IacScan, r.IsScanRequestedByCentralConfig(utils.IacScan), requestedScans...) ||
		utils.IsScanRequested(r.CmdType, utils.ServicesScan, r.IsScanRequestedByCentralConfig(utils.ServicesScan), requestedScans...) ||
		utils.IsScanRequested(r.CmdType, utils.SastScan, r.IsScanRequestedByCentralConfig(utils.SastScan), requestedScans...)
}

func (r *SecurityCommandResults) IsScanRequestedByCentralConfig(scanType utils.SubScanType) (requested *bool) {
	hadModules := false
	for _, target := range r.Targets {
		if len(target.CentralConfigModules) == 0 {
			continue
		}
		hadModules = true
		if targetRequested := target.IsScanRequestedByCentralConfig(scanType); targetRequested != nil && *targetRequested {
			return targetRequested
		}
	}
	if hadModules {
		return utils.NewBoolPtr(false)
	}
	return nil
}

// IsSecretValidationActive returns whether secret token validation is requested for any scan target.
// SecretValidation on the command results reflects system entitlement; cliRequested reflects the --validate-secrets flag.
func (r *SecurityCommandResults) IsSecretValidationActive(cliRequested bool) bool {
	if !r.SecretValidation {
		return false
	}
	for _, target := range r.Targets {
		if target.ShouldValidateSecrets(cliRequested) {
			return true
		}
	}
	return false
}

func (r *SecurityCommandResults) SetMultiScanId(multiScanId string) *SecurityCommandResults {
	r.MultiScanId = multiScanId
	return r
}

func (r *SecurityCommandResults) SetResultsContext(context ResultContext) *SecurityCommandResults {
	r.ResultContext = context
	return r
}

func (r *SecurityCommandResults) SetGitContext(gitContext *xscServices.XscGitInfoContext) *SecurityCommandResults {
	r.GitContext = gitContext
	return r
}

func (r *SecurityCommandResults) SetAllowPartialResults(allowPartialResults bool) *SecurityCommandResults {
	r.AllowPartialResults = allowPartialResults
	return r
}

func (r *SecurityCommandResults) SetResultsPlatformUrl(resultsPlatformUrl string) *SecurityCommandResults {
	r.ResultsPlatformUrl = resultsPlatformUrl
	return r
}

func (r *SecurityCommandResults) SetUploadedArtifactPath(path string) *SecurityCommandResults {
	r.UploadedArtifactPath = path
	return r
}

// --- Aggregated results for all targets ---
// Adds a general error to the command results in different phases of its execution.
// Notice that in some usages we pass constant 'false' to the 'allowSkippingError' parameter in some places, where we wish to force propagation of the error when it occurs.
func (r *SecurityCommandResults) AddGeneralError(err error, allowSkippingError bool) *SecurityCommandResults {
	if err == nil {
		return r
	}
	if allowSkippingError {
		log.Warn(fmt.Sprintf("Partial results are allowed, the error is skipped: %s", err.Error()))
	}
	r.errorsMutex.Lock()
	r.GeneralErrors = append(r.GeneralErrors, SkippableError{ActualError: err, Skip: allowSkippingError})
	r.errorsMutex.Unlock()
	return r
}

// Is the result includes violations
func (r *SecurityCommandResults) HasViolationContext() bool {
	return r.ResultContext.HasViolationContext()
}

// Is the result includes vulnerabilities
func (r *SecurityCommandResults) IncludesVulnerabilities() bool {
	return r.ResultContext.IncludeVulnerabilities
}

// Is the result includes licenses
func (r *SecurityCommandResults) IncludesLicenses() bool {
	return r.ResultContext.IncludeLicenses
}

// Is the result includes sbom
func (r *SecurityCommandResults) IncludesCryptoPosture() bool {
	return r.ResultContext.IncludeCryptoPosture
}

func (r *SecurityCommandResults) IncludesSbom() bool {
	return r.ResultContext.IncludeSbom
}

func (r *SecurityCommandResults) GetTargetsPaths() (paths []string) {
	for _, scan := range r.Targets {
		paths = append(paths, scan.Target)
	}
	return
}

func (r *SecurityCommandResults) GetTargets() (targets []ScanTarget) {
	for _, scan := range r.Targets {
		targets = append(targets, scan.ScanTarget)
	}
	return
}

func (r *SecurityCommandResults) GetTargetResults(target string) *TargetResults {
	for _, scan := range r.Targets {
		if scan.Target == target {
			return scan
		}
	}
	return nil
}

func (r *SecurityCommandResults) GetCommonParentPath() string {
	return utils.GetCommonParentDir(r.GetTargetsPaths()...)
}

func (r *SecurityCommandResults) GetScaScansXrayResults() (results []services.ScanResponse) {
	for _, scan := range r.Targets {
		results = append(results, scan.GetScaScansXrayResults()...)
	}
	return
}

func (r *SecurityCommandResults) HasJasScansResults(scanType jasutils.JasScanType) bool {
	if !r.Entitlements.Jas {
		return false
	}
	for _, target := range r.Targets {
		if target.HasJasScansResults(scanType) {
			return true
		}
	}
	return false
}

func (r *SecurityCommandResults) GetAllErrors() []SkippableError {
	errors := r.ResultsMetaData.GetAllErrors()
	for _, target := range r.Targets {
		errors = append(errors, target.TargetErrors...)
	}
	return errors
}

func (r *SecurityCommandResults) GetErrors() (err error) {
	for _, generalError := range r.GetNotSkippedErrors() {
		err = errors.Join(err, generalError)
	}
	for _, target := range r.Targets {
		if targetErrs := target.GetNotSkippedErrors(); len(targetErrs) > 0 {
			for _, targetErr := range targetErrs {
				err = errors.Join(err, fmt.Errorf("target '%s' errors:\n%s", target.String(), targetErr.Error()))
			}
		}
	}
	return err
}

func (r *SecurityCommandResults) GetTechnologies(additionalTechs ...techutils.Technology) []techutils.Technology {
	technologies := datastructures.MakeSetFromElements(additionalTechs...)
	for _, scan := range r.Targets {
		technologies.AddElements(scan.GetTechnologies()...)
	}
	return technologies.ToSlice()
}

// In case multipleRoots is true, the field Component will show the root of each impact path, otherwise it will show the root's child.
// Set multipleRoots to true in case the given vulnerabilities array contains (or may contain) results of several projects or files (like in binary scan).
func (r *SecurityCommandResults) HasMultipleTargets() bool {
	if len(r.Targets) > 1 {
		return true
	}
	for _, scanTarget := range r.Targets {
		// If there is more than one SCA scan target (i.e multiple files with dependencies information)
		if scanTarget.ScaResults != nil && (len(scanTarget.ScaResults.DeprecatedXrayResults) > 1 || (scanTarget.ScaResults.IsMultipleRootProject != nil && *scanTarget.ScaResults.IsMultipleRootProject)) {
			return true
		}
	}
	return false
}

func (r *SecurityCommandResults) HasInformation() bool {
	for _, target := range r.Targets {
		if target.HasInformation() {
			return true
		}
	}
	return false
}

func (r *SecurityCommandResults) HasFindings() bool {
	for _, target := range r.Targets {
		if target.HasFindings() {
			return true
		}
	}
	return false
}

func (r *SecurityCommandResults) SetViolations(statusCode int, violations violationutils.Violations) *SecurityCommandResults {
	r.Violations = &violations
	r.ViolationsStatusCode = &statusCode
	return r
}

func (r *SecurityCommandResults) GetStatusCodes() ResultsStatus {
	status := ResultsStatus{ViolationsStatusCode: r.ViolationsStatusCode}
	for _, targetResults := range r.Targets {
		status.UpdateStatus(CmdStepSbom, targetResults.ResultsStatus.SbomScanStatusCode)
		status.UpdateStatus(CmdStepSca, targetResults.ResultsStatus.ScaScanStatusCode)
		status.UpdateStatus(CmdStepContextualAnalysis, targetResults.ResultsStatus.ContextualAnalysisStatusCode)
		status.UpdateStatus(CmdStepSecrets, targetResults.ResultsStatus.SecretsScanStatusCode)
		status.UpdateStatus(CmdStepServices, targetResults.ResultsStatus.ServicesScanStatusCode)
		status.UpdateStatus(CmdStepIaC, targetResults.ResultsStatus.IacScanStatusCode)
		status.UpdateStatus(CmdStepSast, targetResults.ResultsStatus.SastScanStatusCode)
		status.UpdateStatus(CmdStepMaliciousCode, targetResults.ResultsStatus.MaliciousScanStatusCode)
		status.UpdateStatus(CmdStepViolations, targetResults.ResultsStatus.ViolationsStatusCode)
	}
	return status
}

// --- Scan on a target ---

func (r *SecurityCommandResults) NewScanResults(target ScanTarget) *TargetResults {
	targetResults := &TargetResults{ScanTarget: target, errorsMutex: sync.Mutex{}}
	if r.Entitlements.Jas {
		targetResults.JasResults = &JasScansResults{JasVulnerabilities: JasScanResults{}, JasViolations: JasScanResults{}}
	}

	r.targetsMutex.Lock()
	r.Targets = append(r.Targets, targetResults)
	r.targetsMutex.Unlock()
	return targetResults
}

func (sr *TargetResults) GetAllErrors() (errors []SkippableError) {
	return append(errors, sr.TargetErrors...)
}

func (sr *TargetResults) GetNotSkippedErrors() []error {
	errors := []error{}
	for _, targetErr := range sr.TargetErrors {
		if targetErr.Skip {
			continue
		}
		errors = append(errors, targetErr.ActualError)
	}
	return errors
}

func (sr *TargetResults) GetErrors() (err error) {
	for _, targetErr := range sr.GetNotSkippedErrors() {
		err = errors.Join(err, targetErr)
	}
	return
}

func (sr *TargetResults) GetDescriptors(rootDir string) []string {
	if sr.ScaResults == nil {
		return nil
	}
	if rootDir == "" {
		// Fall back to the target's own directory if no root directory is provided.
		rootDir = sr.Target
	}
	descriptors := datastructures.MakeSet[string]()
	for _, descriptor := range sr.ScaResults.Descriptors {
		descriptors.Add(utils.GetRelativePath(utils.ToURI(descriptor), utils.ToURI(rootDir)))
	}
	return descriptors.ToSlice()
}

func (sr *TargetResults) GetWatches() []string {
	watches := datastructures.MakeSet[string]()
	for _, xrayResults := range sr.GetScaScansXrayResults() {
		for _, violation := range xrayResults.Violations {
			if violation.WatchName != "" {
				watches.Add(violation.WatchName)
			}
		}
	}
	return watches.ToSlice()
}

func (sr *TargetResults) GetScanIds() []string {
	scanIds := datastructures.MakeSet[string]()
	for _, xrayResults := range sr.GetScaScansXrayResults() {
		if xrayResults.ScanId != "" {
			scanIds.Add(xrayResults.ScanId)
		}
	}
	return scanIds.ToSlice()
}

func (sr *TargetResults) GetScaScansXrayResults() (results []services.ScanResponse) {
	if sr.ScaResults == nil {
		return
	}
	return sr.ScaResults.DeprecatedXrayResults
}

func (sr *TargetResults) GetTechnologies() []techutils.Technology {
	technologiesSet := datastructures.MakeSet[techutils.Technology]()
	technologiesSet.AddElements(sr.DetectedTechnologies()...)
	if sr.ScaResults == nil {
		return technologiesSet.ToSlice()
	}
	for _, scaResult := range sr.ScaResults.DeprecatedXrayResults {
		for _, vulnerability := range scaResult.Vulnerabilities {
			if tech := techutils.ToTechnology(vulnerability.Technology); tech != techutils.NoTech {
				technologiesSet.Add(tech)
			}
		}
		for _, violation := range scaResult.Violations {
			if tech := techutils.ToTechnology(violation.Technology); tech != techutils.NoTech {
				technologiesSet.Add(tech)
			}
		}
	}
	return technologiesSet.ToSlice()
}

func (sr *TargetResults) HasJasScansResults(scanType jasutils.JasScanType) bool {
	if sr.JasResults == nil {
		return false
	}
	return sr.JasResults.HasInformationByType(scanType)
}

func (sr *TargetResults) GetJasScansResults(scanType jasutils.JasScanType) (results []*sarif.Run) {
	if sr.JasResults == nil {
		return
	}
	return sr.JasResults.GetVulnerabilitiesResults(scanType)
}

func (sr *TargetResults) HasInformation() bool {
	if sr.JasResults != nil && sr.JasResults.HasInformation() {
		return true
	}
	if sr.ScaResults != nil && sr.ScaResults.HasInformation() {
		return true
	}
	return sr.CbomResults != nil
}

func (sr *TargetResults) HasFindings() bool {
	if sr.JasResults != nil && sr.JasResults.HasFindings() {
		return true
	}
	if sr.ScaResults != nil && sr.ScaResults.HasFindings() {
		return true
	}
	return false
}

func (sr *TargetResults) AddTargetError(err error, allowSkippingError bool) error {
	if err == nil {
		return nil
	}
	sr.errorsMutex.Lock()
	sr.TargetErrors = append(sr.TargetErrors, SkippableError{ActualError: err, Skip: allowSkippingError})
	sr.errorsMutex.Unlock()
	if allowSkippingError {
		log.Warn(fmt.Sprintf("Partial results are allowed, the error is skipped in target '%s': %s", sr.String(), err.Error()))
		return nil
	}
	return err
}

func (sr *TargetResults) AddApplicabilityScanResults(exitCode int, runs ...*sarif.Run) {
	if sr.JasResults != nil {
		sr.JasResults.ApplicabilityScanResults = append(sr.JasResults.ApplicabilityScanResults, runs...)
	}
	sr.ResultsStatus.UpdateStatus(CmdStepContextualAnalysis, &exitCode)
}

func (sr *TargetResults) AddJasScanResults(scanType jasutils.JasScanType, vulnerabilitiesRuns []*sarif.Run, violationsRuns []*sarif.Run, exitCode int) {
	switch scanType {
	case jasutils.Secrets:
		sr.ResultsStatus.UpdateStatus(CmdStepSecrets, &exitCode)
		if sr.JasResults != nil {
			sr.JasResults.JasVulnerabilities.SecretsScanResults = append(sr.JasResults.JasVulnerabilities.SecretsScanResults, vulnerabilitiesRuns...)
			sr.JasResults.JasViolations.SecretsScanResults = append(sr.JasResults.JasViolations.SecretsScanResults, violationsRuns...)
		}
	case jasutils.Services:
		sr.ResultsStatus.UpdateStatus(CmdStepServices, &exitCode)
		if sr.JasResults != nil {
			sr.JasResults.JasVulnerabilities.ServicesScanResults = append(sr.JasResults.JasVulnerabilities.ServicesScanResults, vulnerabilitiesRuns...)
			sr.JasResults.JasViolations.ServicesScanResults = append(sr.JasResults.JasViolations.ServicesScanResults, violationsRuns...)
		}
	case jasutils.IaC:
		sr.ResultsStatus.UpdateStatus(CmdStepIaC, &exitCode)
		if sr.JasResults != nil {
			sr.JasResults.JasVulnerabilities.IacScanResults = append(sr.JasResults.JasVulnerabilities.IacScanResults, vulnerabilitiesRuns...)
			sr.JasResults.JasViolations.IacScanResults = append(sr.JasResults.JasViolations.IacScanResults, violationsRuns...)
		}
	case jasutils.Sast:
		sr.ResultsStatus.UpdateStatus(CmdStepSast, &exitCode)
		if sr.JasResults != nil {
			sr.JasResults.JasVulnerabilities.SastScanResults = append(sr.JasResults.JasVulnerabilities.SastScanResults, vulnerabilitiesRuns...)
			sr.JasResults.JasViolations.SastScanResults = append(sr.JasResults.JasViolations.SastScanResults, violationsRuns...)
		}
	case jasutils.MaliciousCode:
		sr.ResultsStatus.UpdateStatus(CmdStepMaliciousCode, &exitCode)
		if sr.JasResults != nil {
			sr.JasResults.JasVulnerabilities.MaliciousScanResults = append(sr.JasResults.JasVulnerabilities.MaliciousScanResults, vulnerabilitiesRuns...)
		}
	}
}

func (sr *TargetResults) SetDescriptors(descriptors ...string) *TargetResults {
	if sr.ScaResults == nil {
		sr.ScaResults = &ScaScanResults{}
	}
	sr.ScaResults.Descriptors = descriptors
	return sr
}

func (sr *TargetResults) SetSbom(sbom *cyclonedx.BOM, optionalStatusCodes ...int) *ScaScanResults {
	if sr.ScaResults == nil {
		sr.ScaResults = &ScaScanResults{}
	}
	if sbom != nil {
		// Only overwrite the existing SBOM if it is not nil.
		sr.ScaResults.Sbom = sbom
		sr.ScaResults.IsMultipleRootProject = clientutils.Pointer(IsMultiProject(sbom))
	}
	for _, statusCode := range optionalStatusCodes {
		sr.ResultsStatus.UpdateStatus(CmdStepSbom, &statusCode)
	}
	return sr.ScaResults
}

func (sr *TargetResults) EnrichedSbomScanResults(statusCode int, enrichedSbom *cyclonedx.BOM) *ScaScanResults {
	sr.SetSbom(enrichedSbom)
	sr.ResultsStatus.UpdateStatus(CmdStepSca, &statusCode)
	return sr.ScaResults
}

func (sr *TargetResults) ScaScanResults(statusCode int, responses ...services.ScanResponse) *ScaScanResults {
	if sr.ScaResults == nil {
		sr.ScaResults = &ScaScanResults{}
	}
	sr.ScaResults.DeprecatedXrayResults = append(sr.ScaResults.DeprecatedXrayResults, responses...)
	sr.ResultsStatus.UpdateStatus(CmdStepSca, &statusCode)
	return sr.ScaResults
}

func (ssr *ScaScanResults) HasInformation() bool {
	if ssr.HasFindings() {
		return true
	}
	for _, scanResults := range ssr.DeprecatedXrayResults {
		if len(scanResults.Licenses) > 0 {
			return true
		}
	}
	if ssr.Sbom != nil && ssr.Sbom.Components != nil && len(*ssr.Sbom.Components) > 0 {
		for _, component := range *ssr.Sbom.Components {
			if component.Licenses != nil && len(*component.Licenses) > 0 {
				return true
			}
		}
	}
	return false
}

func (ssr *ScaScanResults) HasFindings() bool {
	for _, scanResults := range ssr.DeprecatedXrayResults {
		if len(scanResults.Vulnerabilities) > 0 || len(scanResults.Violations) > 0 {
			return true
		}
	}
	return ssr.Sbom != nil && ssr.Sbom.Vulnerabilities != nil && len(*ssr.Sbom.Vulnerabilities) > 0
}

func (jsr *JasScansResults) GetApplicabilityScanResults() []*sarif.Run {
	if jsr == nil {
		return nil
	}
	return jsr.ApplicabilityScanResults
}

func (jsr *JasScansResults) GetVulnerabilitiesResults(scanType jasutils.JasScanType) (results []*sarif.Run) {
	switch scanType {
	case jasutils.Secrets:
		return jsr.JasVulnerabilities.SecretsScanResults
	case jasutils.Services:
		return jsr.JasVulnerabilities.ServicesScanResults
	case jasutils.IaC:
		return jsr.JasVulnerabilities.IacScanResults
	case jasutils.Sast:
		return jsr.JasVulnerabilities.SastScanResults
	case jasutils.MaliciousCode:
		return jsr.JasVulnerabilities.MaliciousScanResults
	}
	return
}

func (jsr *JasScansResults) GetViolationsResults(scanType jasutils.JasScanType) (results []*sarif.Run) {
	switch scanType {
	case jasutils.Secrets:
		return jsr.JasViolations.SecretsScanResults
	case jasutils.Services:
		return jsr.JasViolations.ServicesScanResults
	case jasutils.IaC:
		return jsr.JasViolations.IacScanResults
	case jasutils.Sast:
		return jsr.JasViolations.SastScanResults
	}
	return
}

func (jsr *JasScansResults) HasFindings() bool {
	for _, scanType := range jasutils.GetJasScanTypes() {
		if jsr.HasFindingsByType(scanType) {
			return true
		}
	}
	return false
}

func (jsr *JasScansResults) HasFindingsByType(scanType jasutils.JasScanType) bool {
	for _, run := range jsr.GetVulnerabilitiesResults(scanType) {
		for _, result := range run.Results {
			if len(result.Locations) > 0 {
				return true
			}
		}
	}

	for _, run := range jsr.GetViolationsResults(scanType) {
		for _, result := range run.Results {
			if len(result.Locations) > 0 {
				return true
			}
		}
	}
	return false
}

func (jsr *JasScansResults) HasInformation() bool {
	for _, scanType := range jasutils.GetJasScanTypes() {
		if jsr.HasInformationByType(scanType) {
			return true
		}
	}
	return false
}

func (jsr *JasScansResults) HasInformationByType(scanType jasutils.JasScanType) bool {
	if scanType == jasutils.Applicability && len(jsr.ApplicabilityScanResults) > 0 {
		return true
	}
	for _, run := range jsr.GetVulnerabilitiesResults(scanType) {
		if len(run.Results) > 0 {
			return true
		}
	}
	for _, run := range jsr.GetViolationsResults(scanType) {
		if len(run.Results) > 0 {
			return true
		}
	}
	return false
}
