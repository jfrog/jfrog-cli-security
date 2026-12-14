package cluster

// Names are kept in one place because they are still placeholders until the AM and PM teams confirm them.
const (
	// NamespaceName is the hidden top-level namespace: jf cluster ...
	NamespaceName = "cluster"
	// ScanCommandName is the subcommand: jf cluster scan ...
	ScanCommandName = "scan"
	// AnalyzerManagerCommand is the Analyzer Manager command that runs the cluster scanner.
	AnalyzerManagerCommand = "cluster-cbom"
	// ResultsRepoName is the Artifactory repository the CBOMs are uploaded to (the Xray route accepts a fixed set of names).
	ResultsRepoName = "cli-scan-results"
	// UploadPathPrefix is the repo path prefix; a CBOM is stored under <prefix>/<cluster>/.
	UploadPathPrefix = "jf-cluster-scan"
)

// Flag names of "jf cluster scan". The same names are forwarded to the Analyzer Manager where they apply.
const (
	CbomFlag              = "cbom"
	ContextFlag           = "context"
	AllContextsFlag       = "all-contexts"
	IncludeFlag           = "include"
	ExcludeFlag           = "exclude"
	JobsFlag              = "jobs"
	ClusterTimeoutFlag    = "cluster-timeout"
	NoProbeFlag           = "no-probe"
	ProbeTimeoutFlag      = "probe-timeout"
	APIServerFlag         = "api-server"
	OutputDirFlag         = "output-dir"
	ServerIdFlag          = "server-id"
	IgnoreUnreachableFlag = "ignore-unreachable"
	FormatFlag            = "format"
)

// Values of --format. The default is the table; json prints the single JSON document (schemaVersion 1).
const (
	FormatTable = "table"
	FormatJSON  = "json"
)
