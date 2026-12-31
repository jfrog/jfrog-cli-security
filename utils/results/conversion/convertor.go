package conversion

import (
	"slices"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-cli-security/utils/formats"
	"github.com/jfrog/jfrog-cli-security/utils/formats/cdxutils"
	"github.com/jfrog/jfrog-cli-security/utils/formats/sarifutils"
	"github.com/jfrog/jfrog-cli-security/utils/formats/violationutils"
	"github.com/jfrog/jfrog-cli-security/utils/results"
	"github.com/jfrog/jfrog-cli-security/utils/results/conversion/cyclonedxparser"
	"github.com/jfrog/jfrog-cli-security/utils/results/conversion/sarifparser"
	"github.com/jfrog/jfrog-cli-security/utils/results/conversion/simplejsonparser"
	"github.com/jfrog/jfrog-cli-security/utils/results/conversion/summaryparser"
	"github.com/jfrog/jfrog-cli-security/utils/results/conversion/tableparser"
	"github.com/jfrog/jfrog-client-go/xray/services"
	"github.com/owenrumney/go-sarif/v3/pkg/report/v210/sarif"
)

type CommandResultsConvertor struct {
	Params ResultConvertParams
}

type ResultConvertParams struct {
	// If true, a violation context was provided and we expect violation results
	HasViolationContext bool
	// Control if the output should include vulnerabilities information
	IncludeVulnerabilities bool
	// If true and commandType.IsTargetBinary(), binary inner paths in results will be converted to the CI job file (relevant only for SARIF)
	PatchBinaryPaths bool
	// Control if SAST results should be parsed directly into the CycloneDX BOM, if false SARIF runs will be attached at "sast" attribute, diverting from the CDX spec (relevant only for CycloneDX)
	ParseSastResultDirectlyIntoCDX bool
	// Control if the output should include licenses information
	IncludeLicenses bool
	// Control if the output should include SBOM information (relevant only for Table)
	IncludeSbom bool
	// Control if the output should include CBOM (cryptographic bill of materials) information (Table and SimpleJson)
	IncludeCryptoPosture bool
	// Control and override converting command results as multi target results, if nil will be determined by the results.HasMultipleTargets()
	IsMultipleRoots *bool
	// The requested scans to be included in the results, if empty all scans will be included
	RequestedScans []utils.SubScanType
	// Output will contain only the unique violations determined by the GetUniqueKey function (SimpleJson only)
	SimplifiedOutput bool
	// Convert the results to a pretty format if supported (Table and SimpleJson only)
	Pretty bool
	// The JFrog platform URL to be used in the results (Sarif only - GitHub integration)
	PlatformUrl string
	// A list of target names to include in the output, if empty all targets will be included
	IncludeTargets []string
}

func NewCommandResultsConvertor(params ResultConvertParams) *CommandResultsConvertor {
	return &CommandResultsConvertor{Params: params}
}

// Parse a stream of results and convert them to the desired format T
type ResultsStreamFormatParser[T interface{}] interface {
	// Reset the convertor to start converting a new command results
	Reset(metadata results.ResultsMetaData, statusCodes results.ResultsStatus, multipleTargets bool) error
	// Will be called for each scan target (indicating the current is done parsing and starting to parse a new scan)
	ParseNewTargetResults(target results.ScanTarget, errors ...error) error
	// TODO: This method is deprecated and only used for backward compatibility until the new BOM can contain all the information scanResponse contains.
	// Missing attributes:
	// - ExtendedInformation (JfrogResearchInformation): ShortDescription, FullDescription, frogResearchSeverityReasons, Remediation
	DeprecatedParseScaVulnerabilities(descriptors []string, scaResponse services.ScanResponse, applicableScan ...[]*sarif.Run) error
	DeprecatedParseLicenses(scaResponse services.ScanResponse) error
	// Parse SCA content to the current scan target
	ParseSbom(sbom *cyclonedx.BOM) error
	ParseSbomLicenses(sbom *cyclonedx.BOM) error
	ParseCVEs(enrichedSbom *cyclonedx.BOM, applicableScan ...[]*sarif.Run) error
	// Parse the crypto posture (posture, classical risk and asset counts, upload) of the CBOM of the current scan target.
	// ParseCbom is reserved for the assets of the CBOM document itself (results.CbomScanResults.Bom), like ParseSbom for the components.
	ParseCryptoPosture(posture *results.CryptoPosture) error
	// Parse JAS content to the current scan target
	ParseSecrets(secrets ...[]*sarif.Run) error
	ParseServices(services ...[]*sarif.Run) error
	ParseIacs(iacs ...[]*sarif.Run) error
	ParseSast(sast ...[]*sarif.Run) error
	ParseMalicious(malicious ...[]*sarif.Run) error
	// Parse JFrog violations to the format if supported
	ParseViolations(violations violationutils.Violations) error
	// When done parsing the stream results, get the converted content
	Get() (T, error)
}

func (c *CommandResultsConvertor) ConvertToCycloneDx(cmdResults *results.SecurityCommandResults) (bom *cdxutils.FullBOM, err error) {
	parser := cyclonedxparser.NewCmdResultsCycloneDxConverter(c.Params.ParseSastResultDirectlyIntoCDX)
	return parseCommandResults(c.Params, parser, cmdResults)
}

func (c *CommandResultsConvertor) ConvertToSimpleJson(cmdResults *results.SecurityCommandResults) (simpleJsonResults formats.SimpleJsonResults, err error) {
	parser := simplejsonparser.NewCmdResultsSimpleJsonConverter(false, c.Params.SimplifiedOutput)
	return parseCommandResults(c.Params, parser, cmdResults)
}

func (c *CommandResultsConvertor) ConvertToSarif(cmdResults *results.SecurityCommandResults) (sarifReport *sarif.Report, err error) {
	parser := sarifparser.NewCmdResultsSarifConverter(c.Params.PlatformUrl, c.Params.PatchBinaryPaths)
	return parseCommandResults(c.Params, parser, cmdResults)
}

func (c *CommandResultsConvertor) ConvertToTable(cmdResults *results.SecurityCommandResults) (tableResults formats.ResultsTables, err error) {
	parser := tableparser.NewCmdResultsTableConverter(c.Params.Pretty)
	return parseCommandResults(c.Params, parser, cmdResults)
}

func (c *CommandResultsConvertor) ConvertToSummary(cmdResults *results.SecurityCommandResults) (summaryResults formats.ResultsSummary, err error) {
	parser := summaryparser.NewCmdResultsSummaryConverter(c.Params.IncludeVulnerabilities, c.Params.HasViolationContext)
	return parseCommandResults(c.Params, parser, cmdResults)
}

func parseCommandResults[T interface{}](params ResultConvertParams, parser ResultsStreamFormatParser[T], cmdResults *results.SecurityCommandResults) (converted T, err error) {
	multipleTargets := cmdResults.HasMultipleTargets()
	if params.IsMultipleRoots != nil {
		multipleTargets = *params.IsMultipleRoots
	}
	if err = parser.Reset(cmdResults.ResultsMetaData, cmdResults.GetStatusCodes(), multipleTargets); err != nil {
		return
	}
	for _, targetScansResults := range cmdResults.Targets {
		if len(params.IncludeTargets) > 0 && !slices.Contains(params.IncludeTargets, targetScansResults.Target) {
			// Skip this target as it's not in the include list
			continue
		}
		allTargetErrors := targetScansResults.GetAllErrors()
		targetErrors := []error{}
		for _, targetError := range allTargetErrors {
			targetErrors = append(targetErrors, targetError.ActualError)
		}
		if err = parser.ParseNewTargetResults(targetScansResults.ScanTarget, targetErrors...); err != nil {
			return
		}
		if err = parseScaResults(params, parser, cmdResults.CmdType, targetScansResults); err != nil {
			return
		}
		if params.IncludeCryptoPosture && targetScansResults.CbomResults != nil && targetScansResults.CbomResults.Posture != nil {
			if err = parser.ParseCryptoPosture(targetScansResults.CbomResults.Posture); err != nil {
				return
			}
		}
		if !cmdResults.Entitlements.Jas {
			continue
		}
		if err = parseJasResults(params, parser, targetScansResults); err != nil {
			return
		}
	}
	if params.HasViolationContext || cmdResults.HasViolationContext() {
		if err = parseViolations(parser, cmdResults.Violations, cmdResults.Targets); err != nil {
			return
		}
	}
	return parser.Get()
}

func parseScaResults[T interface{}](params ResultConvertParams, parser ResultsStreamFormatParser[T], cmdType utils.CommandType, targetScansResults *results.TargetResults) (err error) {
	// Parse SBOM content first to prepare for parsing SCA results
	if params.IncludeSbom && targetScansResults.ScaResults != nil {
		if err = parser.ParseSbom(targetScansResults.ScaResults.Sbom); err != nil {
			return
		}
	}
	if targetScansResults.ScaResults == nil || !utils.IsScanRequested(cmdType, utils.ScaScan, targetScansResults.IsScanRequestedByCentralConfig(utils.ScaScan), params.RequestedScans...) {
		// Nothing to parse, no SCA results
		return
	}
	// If no enriched SBOM was provided, we can't parse new flow
	if err = parseDeprecatedScaResults(params, parser, targetScansResults); err != nil {
		return
	}
	if targetScansResults.ScaResults.Sbom == nil {
		// If no enriched SBOM was provided, we can't parse new flow
		return
	}
	// ScaResults.Sbom is the canonical enriched BOM. Format parsers must treat it as read-only;
	// export-only mutations belong on parser-owned output (e.g. cyclonedxparser.cdc.bom).
	// Parse the SCA results from the enriched SBOM
	if params.IncludeVulnerabilities && targetScansResults.ScaResults.Sbom.Vulnerabilities != nil {
		var applicableRuns []*sarif.Run
		if targetScansResults.JasResults != nil {
			applicableRuns = targetScansResults.JasResults.ApplicabilityScanResults
		}
		if err = parser.ParseCVEs(targetScansResults.ScaResults.Sbom, applicableRuns); err != nil {
			return
		}
	}
	// Must be called last for cyclonedxparser to be able to attach the licenses to all the components
	if params.IncludeLicenses && targetScansResults.ScaResults.Sbom.Components != nil {
		if err = parser.ParseSbomLicenses(targetScansResults.ScaResults.Sbom); err != nil {
			return
		}
	}
	return
}

func parseDeprecatedScaResults[T interface{}](params ResultConvertParams, parser ResultsStreamFormatParser[T], targetScansResults *results.TargetResults) (err error) {
	if targetScansResults.ScaResults == nil {
		// Nothing to parse, no SCA results
		return
	}
	applicableRuns := []*sarif.Run{}
	if targetScansResults.JasResults != nil {
		applicableRuns = targetScansResults.JasResults.ApplicabilityScanResults
	}
	// Parse deprecated SCA results
	for _, scaResults := range targetScansResults.ScaResults.DeprecatedXrayResults {
		if params.IncludeVulnerabilities {
			if err = parser.DeprecatedParseScaVulnerabilities(targetScansResults.ScaResults.Descriptors, scaResults, applicableRuns); err != nil {
				return
			}
		}
		// Must be called last for cyclonedxparser to be able to attach the licenses to the components
		if params.IncludeLicenses {
			if err = parser.DeprecatedParseLicenses(scaResults); err != nil {
				return
			}
		}
	}
	return
}

func parseJasResults[T interface{}](params ResultConvertParams, parser ResultsStreamFormatParser[T], targetResults *results.TargetResults) (err error) {
	if targetResults.JasResults == nil || !params.IncludeVulnerabilities {
		return
	}
	// Parsing JAS Secrets results
	if err = parser.ParseSecrets(targetResults.JasResults.JasVulnerabilities.SecretsScanResults); err != nil {
		return
	}
	// Parsing JAS Services results
	if err = parser.ParseServices(targetResults.JasResults.JasVulnerabilities.ServicesScanResults); err != nil {
		return
	}
	// Parsing JAS IAC results
	if err = parser.ParseIacs(targetResults.JasResults.JasVulnerabilities.IacScanResults); err != nil {
		return
	}
	// Parsing JAS SAST results
	if err = parser.ParseSast(sarifutils.GroupResultsByLocation(targetResults.JasResults.JasVulnerabilities.SastScanResults)); err != nil {
		return
	}
	// Parsing JAS Malicious Code results
	return parser.ParseMalicious(targetResults.JasResults.JasVulnerabilities.MaliciousScanResults)
}

func parseViolations[T interface{}](parser ResultsStreamFormatParser[T], violations *violationutils.Violations, targets []*results.TargetResults) (err error) {
	if violations == nil || len(targets) == 0 {
		// When there are no targets, there are no violations to parse
		return
	}
	// Parsing JAS Violations results
	if err = parser.ParseViolations(*violations); err != nil {
		return
	}
	return
}
