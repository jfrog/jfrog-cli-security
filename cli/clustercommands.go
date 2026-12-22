package cli

import (
	"context"

	"github.com/jfrog/jfrog-cli-core/v2/common/progressbar"
	"github.com/jfrog/jfrog-cli-core/v2/plugins/components"
	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-security/cbom"
	flags "github.com/jfrog/jfrog-cli-security/cli/docs"
	clusterScanDocs "github.com/jfrog/jfrog-cli-security/cli/docs/cluster/scan"
	"github.com/jfrog/jfrog-cli-security/commands/cluster"
	ioUtils "github.com/jfrog/jfrog-client-go/utils/io"
)

func getClusterNameSpaceCommands() []components.Command {
	return []components.Command{
		{
			Name:          cluster.ScanCommandName,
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
		IgnoreUnreachable:     c.GetBoolFlagValue(flags.ClusterIgnoreUnreachable),
		Args:                  c.Arguments,
	}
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
	return progressbar.ExecWithProgress(&clusterScanWithProgress{ScanCommand: newClusterScanCommand(params, serverDetails), serverDetails: serverDetails})
}

// clusterScanWithProgress adapts the scan command to progressbar.CommandWithProgress, so it gets the same terminal progress bar
// (interactive terminals only, not CI) and usage report as the other commands. The bar shows a spinner, not per-cluster progress.
type clusterScanWithProgress struct {
	*cluster.ScanCommand
	serverDetails *config.ServerDetails
}

func (c *clusterScanWithProgress) Run() error { return c.ScanCommand.Run(context.Background()) }

func (c *clusterScanWithProgress) ServerDetails() (*config.ServerDetails, error) {
	return c.serverDetails, nil
}

func (c *clusterScanWithProgress) CommandName() string { return "cluster_scan" }

func (c *clusterScanWithProgress) SetProgress(ioUtils.ProgressMgr) {}

// newClusterScanCommand wires the production implementations: the Analyzer Manager runner, the summary reader and the Xray uploader.
func newClusterScanCommand(params *cluster.Params, serverDetails *config.ServerDetails) *cluster.ScanCommand {
	return cluster.NewScanCommand(params).
		SetServerDetails(serverDetails).
		SetRunner(cbom.NewRunner()).
		SetSummaryReader(cluster.NewSummaryReader()).
		SetUploader(cluster.NewXrayUploader(serverDetails))
}
