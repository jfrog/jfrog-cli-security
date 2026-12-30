package cli

import (
	"github.com/jfrog/jfrog-cli-core/v2/common/progressbar"
	"github.com/jfrog/jfrog-cli-core/v2/plugins/components"
	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	scanner "github.com/jfrog/jfrog-cli-security/cbom/cluster"
	flags "github.com/jfrog/jfrog-cli-security/cli/docs"
	clusterScanDocs "github.com/jfrog/jfrog-cli-security/cli/docs/cluster/scan"
	"github.com/jfrog/jfrog-cli-security/commands/cluster"
	"github.com/jfrog/jfrog-cli-security/jas"
	"path/filepath"
)

func getClusterNameSpaceCommands() []components.Command {
	return []components.Command{
		{
			Name:          "scan",
			Description:   clusterScanDocs.GetDescription(),
			AIDescription: clusterScanDocs.GetAIDescription(),
			Flags:         flags.GetCommandFlags(flags.ClusterScan),
			Arguments:     clusterScanDocs.GetArguments(),
			Category:      securityCategory,
			Hidden:        true,
			Action:        ClusterScanCmd,
		},
	}
}

// getClusterScanParams reads the flags into params. It makes no network call.
func getClusterScanParams(c *components.Context) *cluster.Params {
	return &cluster.Params{
		Cbom:                  c.GetBoolFlagValue(flags.ClusterCbom),
		Context:               c.GetStringFlagValue(flags.ClusterContext),
		AllContexts:           c.GetBoolFlagValue(flags.ClusterAllContexts),
		Include:               cluster.SplitList(c.GetStringFlagValue(flags.ClusterInclude)),
		Exclude:               cluster.SplitList(c.GetStringFlagValue(flags.ClusterExclude)),
		Jobs:                  c.GetStringFlagValue(flags.ClusterJobs),
		ClusterTimeout:        c.GetStringFlagValue(flags.ClusterTimeout),
		NoProbe:               c.GetBoolFlagValue(flags.ClusterNoProbe),
		ProbeTimeout:          c.GetStringFlagValue(flags.ClusterProbeTimeout),
		APIServer:             c.GetStringFlagValue(flags.ClusterAPIServer),
		MaxProbeTargets:       c.GetStringFlagValue(flags.ClusterMaxProbeTargets),
		DetectTLSInterception: c.GetBoolFlagValue(flags.ClusterDetectTLSInterception),
		EKSCluster:            c.GetStringFlagValue(flags.ClusterEKSCluster),
		AWSRegion:             c.GetStringFlagValue(flags.ClusterAWSRegion),
		OutputDir:             c.GetStringFlagValue(flags.OutputDir),
		Format:                c.GetStringFlagValue(flags.OutputFormat),
		ExtendedTable:         c.GetBoolFlagValue(flags.ExtendedTable),
		ServerId:              c.GetStringFlagValue(flags.ServerId),
		AnalyzerManagerPath:   absoluteAnalyzerManagerPath(c.GetStringFlagValue(flags.AnalyzerManagerCustomPath)),
		Project:               c.GetStringFlagValue(flags.Project),
		IgnoreUnreachable:     c.GetBoolFlagValue(flags.ClusterIgnoreUnreachable),
		Args:                  c.Arguments,
	}
}

// absoluteAnalyzerManagerPath resolves the hidden Analyzer Manager path against the working directory: a bare file name would
// otherwise be searched only in PATH when the runner starts it. An empty path (the default) stays empty.
func absoluteAnalyzerManagerPath(path string) string {
	if path == "" {
		return ""
	}
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}

func ClusterScanCmd(c *components.Context) error {
	params := getClusterScanParams(c)
	// Validate first: a bad command line must fail before any network call, with the help printed; the returned error is the problem (printed once by the caller).
	if err := params.Validate(); err != nil {
		if c.PrintCommandHelp != nil {
			_ = c.PrintCommandHelp(c.CommandName)
		}
		return err
	}
	serverDetails, err := CreateServerDetailsFromFlags(c)
	if err != nil {
		return err
	}
	return progressbar.ExecWithProgress(newClusterScanCommand(params, serverDetails))
}

// newClusterScanCommand wires the production implementations: the Analyzer Manager runner, the summary reader and the Xray uploader.
func newClusterScanCommand(params *cluster.Params, serverDetails *config.ServerDetails) *cluster.ScanCommand {
	return cluster.NewScanCommand(params).
		SetServerDetails(serverDetails).
		SetRunner(&jas.AnalyzerManagerRunner{AnalyzerManagerPath: params.AnalyzerManagerPath}).
		SetSummaryReader(scanner.NewSummaryReader()).
		SetUploader(cluster.NewXrayUploader(serverDetails, params.Project))
}
