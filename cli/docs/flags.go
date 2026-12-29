package docs

import (
	"fmt"
	"strings"

	"github.com/jfrog/jfrog-cli-core/v2/common/cliutils"
	pluginsCommon "github.com/jfrog/jfrog-cli-core/v2/plugins/common"
	"github.com/jfrog/jfrog-cli-core/v2/plugins/components"

	"github.com/jfrog/jfrog-cli-security/commands/git/contributors"
	"github.com/jfrog/jfrog-cli-security/commands/xray/offlineupdate"
	"github.com/jfrog/jfrog-cli-security/utils"
)

const (
	// Security Commands Keys
	XrCurl               = "xr-curl"
	OfflineUpdate        = "offline-update"
	XrScan               = "xr-scan"
	BuildScan            = "build-scan"
	DockerScan           = "docker scan"
	Audit                = "audit"
	CurationAudit        = "curation-audit"
	GitAudit             = "git-audit"
	GitCountContributors = "count-contributors"
	Enrich               = "sbom-enrich"
	UploadCdx            = "upload-cdx"
	MaliciousScan        = "malicious-scan"
	SastServer           = "sast-server"
	Status               = "xr-status"
	ClusterScan          = "cluster-scan"

	// TODO: Deprecated commands (remove at next CLI major version)
	AuditMvn    = "audit-maven"
	AuditGradle = "audit-gradle"
	AuditNpm    = "audit-npm"
	AuditGo     = "audit-go"
	AuditPip    = "audit-pip"
	AuditPipenv = "audit-pipenv"
)

const (
	Mvn       = "mvn"
	Gradle    = "gradle"
	Npm       = "npm"
	Pnpm      = "pnpm"
	Yarn      = "yarn"
	Nuget     = "nuget"
	Go        = "go"
	Pip       = "pip"
	Pipenv    = "pipenv"
	Poetry    = "poetry"
	Swift     = "swift"
	Cocoapods = "cocoapods"
)

const (
	Sca       = "sca"
	Iac       = "iac"
	Sast      = "sast"
	Secrets   = "secrets"
	Services  = "services"
	WithoutCA = "without-contextual-analysis"

	auditSca        = auditPrefix + Sca
	auditIac        = auditPrefix + Iac
	auditSast       = auditPrefix + Sast
	auditSecrets    = auditPrefix + Secrets
	auditServices   = auditPrefix + Services
	auditWithoutCA  = auditPrefix + WithoutCA
	binarySca       = scanPrefix + Sca
	binarySecrets   = scanPrefix + Secrets
	binaryWithoutCA = scanPrefix + WithoutCA

	// Sast related flags
	AddSastRules = "add-sast-rules"
	Port         = "port"
)

const (
	// Cluster scan flags keys
	ClusterCbom                  = "cbom"
	ClusterContext               = "context"
	ClusterAllContexts           = "all-contexts"
	ClusterInclude               = "include"
	ClusterExclude               = "exclude"
	ClusterJobs                  = "jobs"
	ClusterTimeout               = "cluster-timeout"
	ClusterNoProbe               = "no-probe"
	ClusterProbeTimeout          = "probe-timeout"
	ClusterAPIServer             = "api-server"
	ClusterExtendedTable         = "cluster-extended-table"
	ClusterMaxProbeTargets       = "max-probe-targets"
	ClusterDetectTLSInterception = "detect-tls-interception"
	ClusterEKSCluster            = "eks-cluster"
	ClusterAWSRegion             = "aws-region"
	ClusterIgnoreUnreachable     = "ignore-unreachable"
	ClusterProject               = "cluster-project"
	ClusterOutputDir             = "cluster-output-dir"
	ClusterFormat                = "cluster-format"
)

const (
	// Base flags keys
	ServerId    = "server-id"
	Url         = "url"
	XrayUrl     = "xray-url"
	user        = "user"
	password    = "password"
	accessToken = "access-token"

	// Client certification flags
	InsecureTls = "insecure-tls"

	// Generic command flags
	SpecFlag          = "spec"
	Threads           = "threads"
	Recursive         = "recursive"
	RegexpFlag        = "regexp"
	AntFlag           = "ant"
	Project           = "project"
	Exclusions        = "exclusions"
	IncludeDirs       = "include-dirs"
	UseWrapper        = "use-wrapper"
	UseIncludedBuilds = "use-included-builds"
)

const (
	// Unique offline-update flags keys
	LicenseId = "license-id"
	From      = "from"
	To        = "to"
	Version   = "version"
	Target    = "target"
	Stream    = "stream"
	Periodic  = "periodic"

	// Unique scan and audit flags
	scanPrefix          = "scan-"
	scanRecursive       = scanPrefix + Recursive
	scanRegexp          = scanPrefix + RegexpFlag
	scanAnt             = scanPrefix + AntFlag
	OutputFormat        = "format"
	BypassArchiveLimits = "bypass-archive-limits"
	Watches             = "watches"
	RepoPath            = "repo-path"
	UploadRepoPath      = "rt-" + RepoPath
	Licenses            = "licenses"
	Sbom                = "sbom"
	Snippet             = "snippet"
	Fail                = "fail"
	ExtendedTable       = "extended-table"
	MinSeverity         = "min-severity"
	FixableOnly         = "fixable-only"
	Rescan              = "rescan"
	TriggerScanRetries  = "trigger-scan-retries"
	Vuln                = "vuln"
	Violations          = "violations"
	buildPrefix         = "build-"
	BuildVuln           = buildPrefix + Vuln
	BuildViolations     = buildPrefix + Violations
	ScanVuln            = scanPrefix + Vuln
	SecretValidation    = "validate-secrets"
	StaticSca           = "static-sca"
	malProjectKey       = Project
	scanProjectKey      = scanPrefix + Project
	uploadProjectKey    = UploadCdx + "-" + Project

	// Unique audit flags
	auditPrefix                   = "audit-"
	ExclusionsAudit               = auditPrefix + Exclusions
	useWrapperAudit               = auditPrefix + UseWrapper
	ExcludeTestDeps               = "exclude-test-deps"
	DepType                       = "dep-type"
	MaxTreeDepth                  = "max-tree-depth"
	ThirdPartyContextualAnalysis  = "third-party-contextual-analysis"
	RequirementsFile              = "requirements-file"
	WorkingDirs                   = "working-dirs"
	OutputDir                     = "output-dir"
	SkipAutoInstall               = "skip-auto-install"
	AllowPartialResults           = "allow-partial-results"
	XrayLibPluginBinaryCustomPath = "xray-lib-plugin-path"
	AnalyzerManagerCustomPath     = "analyzer-manager-path"

	// Unique status flags
	StatusOutput = "xr-status-format"

	// Unique curation flags
	CurationOutput        = "curation-format"
	DockerImageName       = "image"
	HuggingFaceModel      = "hugging-face-model"
	SolutionPath          = "solution-path"
	IncludeCachedPackages = "include-cached-packages"
	LegacyPeerDeps        = "legacy-peer-deps"
	RunNative             = "run-native"
	MvnIncludePluginDeps  = "mvn-include-plugin-deps"
	Script                = "script"

	// Unique git flags
	gitPrefix       = "git-"
	InputFile       = "input-file"
	ScmType         = "scm-type"
	ScmApiUrl       = "scm-api-url"
	Token           = "token"
	Owner           = "owner"
	RepoName        = "repo-name"
	Months          = "months"
	DetailedSummary = "detailed-summary"
	CacheValidity   = "cache-validity"
	GitThreads      = gitPrefix + Threads

	UseConfigProfile = "use-config-profile"
	Workspace        = "workspace"
)

// Mapping between security commands (key) and their flags (key).
var commandFlags = map[string][]string{
	XrCurl:        {ServerId},
	OfflineUpdate: {LicenseId, From, To, Version, Target, Stream, Periodic},
	XrScan: {
		Url, XrayUrl, user, password, accessToken, ServerId, SpecFlag, Threads, scanRecursive, scanRegexp, scanAnt,
		scanProjectKey, Watches, RepoPath, Licenses, Sbom, OutputFormat, Fail, ExtendedTable, BypassArchiveLimits, MinSeverity, FixableOnly, ScanVuln, InsecureTls,
		binarySca, binarySecrets, binaryWithoutCA, SecretValidation, OutputDir, AnalyzerManagerCustomPath,
	},
	Enrich: {
		Url, XrayUrl, user, password, accessToken, ServerId, Threads, InsecureTls,
	},
	MaliciousScan: {
		Url, XrayUrl, user, password, accessToken, ServerId, Threads, InsecureTls, OutputFormat, MinSeverity, AnalyzerManagerCustomPath, WorkingDirs, malProjectKey,
	},
	BuildScan: {
		Url, XrayUrl, user, password, accessToken, ServerId, scanProjectKey, BuildVuln, BuildViolations, OutputFormat, Fail, ExtendedTable, Rescan, InsecureTls, TriggerScanRetries,
	},
	DockerScan: {
		Url, XrayUrl, user, password, accessToken, ServerId, scanProjectKey, Watches, RepoPath, Licenses, Sbom, OutputFormat, Fail, ExtendedTable, BypassArchiveLimits, MinSeverity, FixableOnly, ScanVuln, InsecureTls,
		binarySca, binarySecrets, binaryWithoutCA, SecretValidation, OutputDir, AnalyzerManagerCustomPath,
	},
	Audit: {
		Url, XrayUrl, user, password, accessToken, ServerId, InsecureTls, scanProjectKey, Watches, RepoPath, Snippet, Sbom, Licenses, OutputFormat, ExcludeTestDeps,
		useWrapperAudit, DepType, RequirementsFile, Fail, ExtendedTable, WorkingDirs, ExclusionsAudit, Mvn, Gradle, Npm,
		Pnpm, Yarn, Go, Swift, Cocoapods, Nuget, Pip, Pipenv, Poetry, MinSeverity, FixableOnly, ThirdPartyContextualAnalysis, Threads,
		auditSca, auditIac, auditSast, auditSecrets, auditServices, auditWithoutCA, SecretValidation, ScanVuln, OutputDir, SkipAutoInstall, AllowPartialResults, MaxTreeDepth,
		StaticSca, XrayLibPluginBinaryCustomPath, AnalyzerManagerCustomPath, UseIncludedBuilds, AddSastRules,
	},
	UploadCdx: {
		UploadRepoPath, uploadProjectKey,
	},
	GitAudit: {
		// Connection params
		Url, XrayUrl, user, password, accessToken, ServerId, InsecureTls,
		// Violations params
		scanProjectKey, Watches, Snippet, ScanVuln, Fail,
		// Scan params
		Threads, ExclusionsAudit, WorkingDirs, Workspace,
		auditSca, auditIac, auditSast, auditSecrets, auditServices, auditWithoutCA, SecretValidation, Sbom, UseConfigProfile,
		// Output params
		Licenses, OutputFormat, ExtendedTable, OutputDir,
		// Scan Logic params
		StaticSca, XrayLibPluginBinaryCustomPath, AnalyzerManagerCustomPath, AddSastRules,
	},
	CurationAudit: {
		CurationOutput, WorkingDirs, Threads, RequirementsFile, InsecureTls, useWrapperAudit, UseIncludedBuilds, SolutionPath, DockerImageName, HuggingFaceModel, IncludeCachedPackages, MvnIncludePluginDeps, LegacyPeerDeps, RunNative, Script,
	},
	GitCountContributors: {
		InputFile, ScmType, ScmApiUrl, Token, Owner, RepoName, Months, DetailedSummary, InsecureTls, GitThreads, CacheValidity,
	},
	SastServer: {
		Port,
	},
	ClusterScan: {
		ClusterCbom, ClusterContext, ClusterAllContexts, ClusterInclude, ClusterExclude, ClusterJobs, ClusterTimeout, ClusterNoProbe,
		ClusterProbeTimeout, ClusterMaxProbeTargets, ClusterDetectTLSInterception, ClusterAPIServer, ClusterEKSCluster, ClusterAWSRegion, ClusterOutputDir, ClusterFormat, ClusterExtendedTable, AnalyzerManagerCustomPath, Url, XrayUrl, user, password, accessToken, ServerId, InsecureTls, ClusterProject, ClusterIgnoreUnreachable,
	},
	Status: {
		Url, XrayUrl, user, password, accessToken, ServerId, scanProjectKey, StatusOutput, InsecureTls,
	},
	// TODO: Deprecated commands (remove at next CLI major version)
	AuditMvn: {
		Url, user, password, accessToken, ServerId, InsecureTls, scanProjectKey, ExclusionsAudit, Watches, RepoPath, Licenses, OutputFormat, Fail, ExtendedTable, useWrapperAudit,
	},
	AuditGradle: {
		Url, user, password, accessToken, ServerId, ExcludeTestDeps, ExclusionsAudit, useWrapperAudit, scanProjectKey, Watches, RepoPath, Licenses, OutputFormat, Fail, ExtendedTable,
	},
	AuditNpm: {
		Url, user, password, accessToken, ServerId, DepType, scanProjectKey, ExclusionsAudit, Watches, RepoPath, Licenses, OutputFormat, Fail, ExtendedTable,
	},
	AuditGo: {
		Url, user, password, accessToken, ServerId, scanProjectKey, ExclusionsAudit, Watches, RepoPath, Licenses, OutputFormat, Fail, ExtendedTable,
	},
	AuditPip: {
		Url, user, password, accessToken, ServerId, RequirementsFile, scanProjectKey, ExclusionsAudit, Watches, RepoPath, Licenses, OutputFormat, Fail, ExtendedTable,
	},
	AuditPipenv: {
		Url, user, password, accessToken, ServerId, scanProjectKey, ExclusionsAudit, Watches, RepoPath, Licenses, OutputFormat, ExtendedTable,
	},
}

// Security Flag keys mapped to their corresponding components.Flag definition.
var flagsMap = map[string]components.Flag{
	// Common commands flags
	ServerId:    components.NewStringFlag(ServerId, "Server ID configured using the config command."),
	Url:         components.NewStringFlag(Url, "Specifies the URL of the JFrog platform."),
	XrayUrl:     components.NewStringFlag(XrayUrl, "Specifies the URL of your Xray server."),
	user:        components.NewStringFlag(user, "Specifies the user name of your JFrog platform."),
	password:    components.NewStringFlag(password, "Specifies the user password of your JFrog platform."),
	accessToken: components.NewStringFlag(accessToken, "Specifies the access token of your JFrog platform."),
	Threads:     components.NewStringFlag(Threads, "The number of parallel threads used to scan the source code project.", components.WithIntDefaultValue(cliutils.Threads)),
	// Xray flags
	LicenseId: components.NewStringFlag(LicenseId, "Xray license ID.", components.SetMandatory(), components.WithHelpValue("Xray license ID")),
	From:      components.NewStringFlag(From, "From update date in YYYY-MM-DD format."),
	To:        components.NewStringFlag(To, "To update date in YYYY-MM-DD format."),
	Version:   components.NewStringFlag(Version, "Xray API version."),
	Target:    components.NewStringFlag(Target, "Target directory to download the updates to.", components.WithStrDefaultValue("./")),
	Stream:    components.NewStringFlag(Stream, fmt.Sprintf("Xray DBSync V3 stream, Possible values are: %s.", offlineupdate.NewValidStreams().GetValidStreamsString())),
	Periodic:  components.NewBoolFlag(Periodic, fmt.Sprintf("Set to true to get the Xray DBSync V3 Periodic Package (Use with %s flag).", Stream)),
	// Scan flags
	SpecFlag:         components.NewStringFlag(SpecFlag, "Path to a File Spec."),
	scanRecursive:    components.NewBoolFlag(Recursive, "Set to false if you do not wish to collect artifacts in sub-folders to be scanned by Xray.", components.WithBoolDefaultValue(true)),
	scanRegexp:       components.NewBoolFlag(RegexpFlag, "Set to true to use a regular expression instead of wildcards expression to collect files to scan."),
	scanAnt:          components.NewBoolFlag(AntFlag, "Set to true to use an ant pattern instead of wildcards expression to collect files to scan."),
	scanProjectKey:   components.NewStringFlag(Project, "JFrog project key, to enable Xray to determine security violations accordingly. The command accepts this option only if the --repo-path and --watches options are not provided. If none of the three options are provided, the command will show all known vulnerabilities."),
	malProjectKey:    components.NewStringFlag(Project, "JFrog project key"),
	uploadProjectKey: components.NewStringFlag(Project, "JFrog project key to upload the file to."),
	Watches:          components.NewStringFlag(Watches, "Comma-separated list of Xray watches to determine violations. Supported violations are CVEs, operational risk, and Licenses. Incompatible with --project and --repo-path."),
	RepoPath:         components.NewStringFlag(RepoPath, "Artifactory repository path, to enable Xray to determine violations accordingly. The command accepts this option only if the --project and --watches options are not provided. If none of the three options are provided, the command will show all known vulnerabilities."),
	Snippet:          components.NewBoolFlag(Snippet, "Set to true if you'd like to enables snippet-level detection to identify copied code from third-party components and surface related license violations.", components.SetHiddenBoolFlag()),
	Licenses:         components.NewBoolFlag(Licenses, "Set if you'd also like the list of licenses to be displayed."),
	Sbom:             components.NewBoolFlag(Sbom, "Set if you'd like all the SBOM (Software Bill of Materials) components to be displayed and not only the affected. Ignored if provided 'format' is not 'table' or 'cyclonedx'."),
	OutputFormat: components.NewStringFlag(
		OutputFormat,
		"Defines the output format of the command. Acceptable values are: table, json, simple-json, sarif and cyclonedx. Note: the json format doesn't include information about scans that are included as part of the Advanced Security package. Note: cycloneDx format does support information about violations, only vulnerabilities are currently supported",
		components.WithStrDefaultValue("table"),
	),
	Fail:                components.NewBoolFlag(Fail, fmt.Sprintf("When using one of the flags --%s, --%s or --%s and a 'Fail build' rule is matched, the command will return exit code 3. Set to false if you'd like to see violations with exit code 0.", Watches, Project, RepoPath), components.WithBoolDefaultValue(true)),
	ExtendedTable:       components.NewBoolFlag(ExtendedTable, "Set to true if you'd like the table to include extended fields such as 'CVSS' & 'Xray Issue Id'. Ignored if provided 'format' is not 'table'."),
	BypassArchiveLimits: components.NewBoolFlag(BypassArchiveLimits, "Set to true to bypass the indexer-app archive limits."),
	MinSeverity:         components.NewStringFlag(MinSeverity, "Set the minimum severity of issues to display. Acceptable values include: Low, Medium, High, Critical, and Scanned - No Issues."),
	FixableOnly:         components.NewBoolFlag(FixableOnly, "Set to true if you wish to display issues that have a fix version only."),
	Rescan:              components.NewBoolFlag(Rescan, "Set to true when scanning an already successfully scanned build, for example after adding an ignore rule."),
	TriggerScanRetries:  components.NewStringFlag(TriggerScanRetries, "Defines how many times Xray retries triggering the build scan after a failure.", components.WithIntDefaultValue(12)), // 5 seconds * 12 = 1 minute
	BuildVuln:           components.NewBoolFlag(Vuln, "Set to true if you'd like to receive all vulnerabilities, regardless of the policy configured in Xray. Ignored if provided 'format' is 'sarif'."),
	BuildViolations:     components.NewBoolFlag(Violations, fmt.Sprintf("Controls whether policy violations are included in build-scan results. When set to false, violations are excluded from CLI output and from violation enrichment. With --%s, violations are always included regardless of this flag. If disabled, the CLI does not fail on Xray fail_build responses when --%s is used, and the results writer omits violation context accordingly.", Project, Fail), components.WithBoolDefaultValue(true)),
	ScanVuln:            components.NewBoolFlag(Vuln, "Set to true if you'd like to receive all vulnerabilities, regardless of the policy configured in Xray."),
	InsecureTls:         components.NewBoolFlag(InsecureTls, "Set to true to skip TLS certificates verification."),
	ExcludeTestDeps:     components.NewBoolFlag(ExcludeTestDeps, "[Gradle] Set to true if you'd like to exclude Gradle test dependencies from Xray scanning."),
	useWrapperAudit: components.NewBoolFlag(
		UseWrapper,
		"[Gradle, Maven] Set to true if you'd like to use the Gradle or Maven wrapper.",
		components.WithBoolDefaultValue(true),
	),
	UseIncludedBuilds: components.NewBoolFlag(
		UseIncludedBuilds,
		"[Gradle] Set to true if you'd like to take into account included builds (composite builds) of gradle projects, in addition to including subprojects",
	),
	WorkingDirs:         components.NewStringFlag(WorkingDirs, "A comma-separated(,) list of relative working directories, to determine the audit targets locations. If flag isn't provided, a recursive scan is triggered from the root directory of the project."),
	OutputDir:           components.NewStringFlag(OutputDir, "Target directory to save partial results to.", components.SetHiddenStrFlag()),
	UploadRepoPath:      components.NewStringFlag(UploadRepoPath, "Artifactory repository name or path to upload the cyclonedx file to. If no name or path are provided, a local generic repository will be created which will automatically be indexed by Xray.", components.WithStrDefaultValue("import-cdx-scan-results")),
	SkipAutoInstall:     components.NewBoolFlag(SkipAutoInstall, "Set to true to skip auto-install of dependencies in un-built modules. Currently supported for Yarn, NPM, Pip, and Poetry.", components.SetHiddenBoolFlag()),
	AllowPartialResults: components.NewBoolFlag(AllowPartialResults, "Set to true to allow partial results and continuance of the scan in case of certain errors.", components.SetHiddenBoolFlag()),
	ExclusionsAudit: components.NewStringFlag(
		Exclusions,
		"List of semicolon-separated(;) exclusions, utilized to skip sub-projects from undergoing an audit. These exclusions may incorporate the * and ? wildcards.",
		components.WithStrDefaultValue(strings.Join(utils.DefaultScaExcludePatterns, ";")),
	),
	Mvn:          components.NewBoolFlag(Mvn, "Set to true to request audit for a Maven project."),
	Gradle:       components.NewBoolFlag(Gradle, "Set to true to request audit for a Gradle project."),
	Npm:          components.NewBoolFlag(Npm, "Set to true to request audit for a npm project."),
	Pnpm:         components.NewBoolFlag(Pnpm, "Set to true to request audit for a Pnpm project."),
	Yarn:         components.NewBoolFlag(Yarn, "Set to true to request audit for a Yarn project."),
	Nuget:        components.NewBoolFlag(Nuget, "Set to true to request audit for a .NET project."),
	Pip:          components.NewBoolFlag(Pip, "Set to true to request audit for a Pip project."),
	Pipenv:       components.NewBoolFlag(Pipenv, "Set to true to request audit for a Pipenv project."),
	Poetry:       components.NewBoolFlag(Poetry, "Set to true to request audit for a Poetry project."),
	Go:           components.NewBoolFlag(Go, "Set to true to request audit for a Go project."),
	Swift:        components.NewBoolFlag(Swift, "Set to true to request audit for a Swift project."),
	Cocoapods:    components.NewBoolFlag(Cocoapods, "Set to true to request audit for a Cocoapods project."),
	DepType:      components.NewStringFlag(DepType, "[npm] Defines npm dependencies type. Possible values are: all, devOnly and prodOnly."),
	MaxTreeDepth: components.NewStringFlag(MaxTreeDepth, "[pnpm] Max depth of the generated dependencies tree for SCA scan.", components.WithStrDefaultValue("Infinity")),
	ThirdPartyContextualAnalysis: components.NewBoolFlag(
		ThirdPartyContextualAnalysis,
		"[npm] when set, the Contextual Analysis scan also uses the code of the project dependencies to determine the applicability of the vulnerability.",
		components.SetHiddenBoolFlag(),
	),
	RequirementsFile:              components.NewStringFlag(RequirementsFile, "[Pip] Defines pip requirements file name. For example: 'requirements.txt'."),
	AnalyzerManagerCustomPath:     components.NewStringFlag(AnalyzerManagerCustomPath, "Defines the custom path to the analyzer-manager binary.", components.SetHiddenStrFlag()),
	XrayLibPluginBinaryCustomPath: components.NewStringFlag(XrayLibPluginBinaryCustomPath, "Defines the custom path to the xray-lib-plugin binary.", components.SetHiddenStrFlag()),
	StaticSca:                     components.NewBoolFlag(StaticSca, "Set to true to use the new SCA engine which is based on lock files.", components.SetHiddenBoolFlag()),
	CurationOutput:                components.NewStringFlag(OutputFormat, "Defines the output format of the command. Acceptable values are: table, json.", components.WithStrDefaultValue("table")),
	StatusOutput:                  components.NewStringFlag(OutputFormat, "Defines the output format of the command. Acceptable values are: table, json.", components.WithStrDefaultValue("table")),
	SolutionPath:                  components.NewStringFlag(SolutionPath, "Path to the .NET solution file (.sln or .slnx) to use when multiple solution files are present in the directory."),
	IncludeCachedPackages:         components.NewBoolFlag(IncludeCachedPackages, "When set to true, the system will audit cached packages. This configuration is mandatory for Curation on-demand workflows, which rely on package caching."),
	MvnIncludePluginDeps:          components.NewBoolFlag(MvnIncludePluginDeps, "[Maven] When set to true, Maven build-plugin transitive dependencies are resolved and included in the curation evaluation. By default only project dependencies are scanned."),
	LegacyPeerDeps:                components.NewBoolFlag(LegacyPeerDeps, "[npm] Pass --legacy-peer-deps to npm install to bypass peer-dependency version conflicts."),
	RunNative:                     components.NewBoolFlag(RunNative, "[npm] Use the native npm client for dependency resolution. Reads Artifactory URL and repository from the project's .npmrc registry — no 'jf npm-config' required. Respects .npmrc and Volta configuration."),
	Script:                        components.NewStringFlag(Script, "[uv] Path to a PEP 723 inline-script .py file to audit standalone, instead of scanning the working directory for a pyproject.toml/uv.lock project."),
	binarySca:                     components.NewBoolFlag(Sca, fmt.Sprintf("Selective scanners mode: Execute SCA (Software Composition Analysis) sub-scan. Use --%s to run both SCA and Contextual Analysis. Use --%s --%s to to run SCA. Can be combined with --%s.", Sca, Sca, WithoutCA, Secrets)),
	binarySecrets:                 components.NewBoolFlag(Secrets, fmt.Sprintf("Selective scanners mode: Execute Secrets sub-scan. Can be combined with --%s.", Sca)),
	binaryWithoutCA:               components.NewBoolFlag(WithoutCA, fmt.Sprintf("Selective scanners mode: Disable Contextual Analysis scanner after SCA. Relevant only with --%s flag.", Sca)),
	auditSca:                      components.NewBoolFlag(Sca, fmt.Sprintf("Selective scanners mode: Execute SCA (Software Composition Analysis) sub-scan. Use --%s to run both SCA and Contextual Analysis. Use --%s --%s to to run SCA. Can be combined with --%s, --%s, --%s and --%s.", Sca, Sca, WithoutCA, Secrets, Sast, Iac, Services)),
	auditIac:                      components.NewBoolFlag(Iac, fmt.Sprintf("Selective scanners mode: Execute IaC sub-scan. Can be combined with --%s, --%s, --%s and --%s.", Sca, Secrets, Sast, Services)),
	auditSast:                     components.NewBoolFlag(Sast, fmt.Sprintf("Selective scanners mode: Execute SAST sub-scan. Can be combined with --%s, --%s, --%s and --%s.", Sca, Secrets, Iac, Services)),
	auditSecrets:                  components.NewBoolFlag(Secrets, fmt.Sprintf("Selective scanners mode: Execute Secrets sub-scan. Can be combined with --%s, --%s, --%s and --%s.", Sca, Sast, Iac, Services)),
	auditServices:                 components.NewBoolFlag(Services, fmt.Sprintf("Selective scanners mode: Execute Services sub-scan. Can be combined with --%s, --%s, --%s and --%s.", Sca, Secrets, Sast, Iac)),
	auditWithoutCA:                components.NewBoolFlag(WithoutCA, fmt.Sprintf("Selective scanners mode: Disable Contextual Analysis scanner after SCA. Relevant only with --%s flag.", Sca)),
	SecretValidation:              components.NewBoolFlag(SecretValidation, fmt.Sprintf("Selective scanners mode: Triggers token validation on found secrets. Relevant only with --%s flag.", Secrets)),

	AddSastRules: components.NewStringFlag(AddSastRules, "Incorporate any additional SAST rules (in JSON format, with absolute path) into this local scan."),
	Port:         components.NewStringFlag(Port, "Specifies the port to run the SAST server on.", components.SetMandatory()),

	UseConfigProfile: components.NewBoolFlag(UseConfigProfile, "Set to false to override config profile for the audit.", components.WithBoolDefaultValue(true), components.SetHiddenBoolFlag()),
	Workspace:        components.NewStringFlag(Workspace, "Optional workspace name for repositories with multiple config profiles. Used with the repository URL to fetch the matching config profile from the JFrog Platform."),

	// Docker flags
	DockerImageName:  components.NewStringFlag(DockerImageName, "Specifies the Docker image name to audit. Uses the same format as the Docker CLI, including Artifactory-hosted images."),
	HuggingFaceModel: components.NewStringFlag(HuggingFaceModel, "Hugging Face model(s) to audit, in '<repo-id>[:revision]' format. Multiple models can be comma-separated."),

	// Git flags
	InputFile: components.NewStringFlag(InputFile, "Path to an input file in YAML format contains multiple git providers. With this option, all other scm flags will be ignored and only git servers mentioned in the file will be examined.."),
	ScmType:   components.NewStringFlag(ScmType, fmt.Sprintf("SCM type. Possible values are: %s.", contributors.NewScmType().GetValidScmTypeString())),
	ScmApiUrl: components.NewStringFlag(ScmApiUrl, "SCM API URL. For example: 'https://api.github.com'."),
	// jfrog-ignore: false positive, not hardcoded credentials
	Token:           components.NewStringFlag(Token, fmt.Sprintf("SCM API token. In the absence of a flag, tokens should be passed in the %s environment variable, or in the corresponding environment variables '%s'.", contributors.GenericGitTokenEnvVar, contributors.NewScmType().GetOptionalScmTypeTokenEnvVars())),
	Owner:           components.NewStringFlag(Owner, "The format of the owner key depends on the Git provider: On GitHub and GitLab, the owner is typically an individual or an organization, On Bitbucket, the owner can also be a project. In the case of a private instance on Bitbucket, the individual or organization name should be prefixed with '~'."),
	RepoName:        components.NewStringFlag(RepoName, "List of semicolon-separated(;) repositories names to analyze, If not provided all repositories related to the provided owner will be analyzed."),
	Months:          components.NewStringFlag(Months, "Number of months to analyze.", components.WithIntDefaultValue(contributors.DefaultContContributorsMonths)),
	DetailedSummary: components.NewBoolFlag(DetailedSummary, "Set to true to get a contributors detailed summary."),
	CacheValidity:   components.NewStringFlag(CacheValidity, "Number of days a cached repository result remains valid. Set to 0 to ignore cache and force a full re-scan.", components.WithIntDefaultValue(contributors.DefaultCacheValidity)),
	// Cluster scan flags
	ClusterCbom:                  components.NewBoolFlag(ClusterCbom, "Generate a CycloneDX CBOM (Cryptographic Bill of Materials)."),
	ClusterContext:               components.NewStringFlag(ClusterContext, "The kubeconfig context to scan. Default: the current context."),
	ClusterAllContexts:           components.NewBoolFlag(ClusterAllContexts, "Scan every context in the kubeconfig that passes --include and --exclude. Implied by --include."),
	ClusterInclude:               components.NewStringFlag(ClusterInclude, "Semicolon-separated(;) regular expressions (Go syntax) for context names: only matching contexts are scanned. Implies --all-contexts. Default: all contexts."),
	ClusterExclude:               components.NewStringFlag(ClusterExclude, "Semicolon-separated(;) regular expressions (Go syntax) for context names: matching contexts are skipped. Can be used only with --all-contexts or --include. Default: none."),
	ClusterJobs:                  components.NewStringFlag(ClusterJobs, "Number of clusters to scan in parallel. Can be used only with --all-contexts. Default: 4."),
	ClusterTimeout:               components.NewStringFlag(ClusterTimeout, "Seconds before the scan of one cluster is abandoned. Default: 1800."),
	ClusterNoProbe:               components.NewBoolFlag(ClusterNoProbe, "Make no TLS connections (and no DNS lookups) to the cluster's endpoints: the TLS probes are skipped."),
	ClusterProbeTimeout:          components.NewStringFlag(ClusterProbeTimeout, "Seconds per TLS handshake of a probe. Default: 10."),
	ClusterMaxProbeTargets:       components.NewStringFlag(ClusterMaxProbeTargets, "Maximum number of TLS endpoints probed per cluster; the rest are reported as not measured (probe-cap). Default: 200. 0 means no cap (probe every endpoint). Maximum: 100000."),
	ClusterDetectTLSInterception: components.NewBoolFlag(ClusterDetectTLSInterception, "Leave out endpoints answered by a TLS-inspecting proxy (Zscaler, Netskope, Palo Alto, Fortinet, Blue Coat, Forcepoint) and report them as not measured."),
	ClusterAPIServer:             components.NewStringFlag(ClusterAPIServer, "Single cluster only: the real https API server URL to probe, when the kubeconfig points at a proxy. Cannot be used with --all-contexts. Default: the server of the kubeconfig."),
	ClusterEKSCluster:            components.NewStringFlag(ClusterEKSCluster, "Single cluster only: the EKS cluster name for the encryption key lookup. Cannot be used with --all-contexts. Default: auto-detected."),
	ClusterAWSRegion:             components.NewStringFlag(ClusterAWSRegion, "Single cluster only: the AWS region for the EKS encryption key lookup. Cannot be used with --all-contexts. Default: auto-detected."),
	ClusterProject:               components.NewStringFlag(Project, "JFrog project key. Required when the access token is scoped to a project: the Xray version and entitlement checks and the CBOM uploads are made in that project."),
	ClusterIgnoreUnreachable:     components.NewBoolFlag(ClusterIgnoreUnreachable, "Do not fail the command when a cluster is unreachable."),
	ClusterExtendedTable:         components.NewBoolFlag(ExtendedTable, "Add the posture and classical risk counts, the asset types and the not-measured detail to the table. Ignored if provided 'format' is not 'table'."),
	ClusterFormat:                components.NewStringFlag(OutputFormat, "Defines the output format of the command. Acceptable values are: table, simple-json. With simple-json, stdout holds exactly one JSON document.", components.WithStrDefaultValue("table")),
	ClusterOutputDir:             components.NewStringFlag(OutputDir, "Directory for the CBOM files and summary.json. Default: a new temporary directory. The directory is kept and holds cluster host names."),
	GitThreads:                   components.NewStringFlag(Threads, "Number of parallel threads for scanning repositories.", components.WithIntDefaultValue(contributors.DefaultThreads)),
}

func GetCommandFlags(cmdKey string) []components.Flag {
	return pluginsCommon.GetCommandFlags(cmdKey, commandFlags, flagsMap)
}
