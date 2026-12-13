package cli

import (
	"context"

	"github.com/jfrog/jfrog-cli-core/v2/plugins/components"
	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	securityxray "github.com/jfrog/jfrog-cli-core/v2/utils/xray"
	flags "github.com/jfrog/jfrog-cli-security/cli/docs"
	clusterScanDocs "github.com/jfrog/jfrog-cli-security/cli/docs/cluster/scan"
	"github.com/jfrog/jfrog-cli-security/commands/cluster"
	"github.com/jfrog/jfrog-cli-security/jas"
	"github.com/jfrog/jfrog-client-go/utils/log"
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
		Cbom:              c.GetBoolFlagValue(flags.ClusterCbom),
		Context:           c.GetStringFlagValue(flags.ClusterContext),
		AllContexts:       c.GetBoolFlagValue(flags.ClusterAllContexts),
		Include:           cluster.SplitList(c.GetStringFlagValue(flags.ClusterInclude)),
		Exclude:           cluster.SplitList(c.GetStringFlagValue(flags.ClusterExclude)),
		Jobs:              c.GetStringFlagValue(flags.ClusterJobs),
		ClusterTimeout:    c.GetStringFlagValue(flags.ClusterTimeout),
		NoProbe:           c.GetBoolFlagValue(flags.ClusterNoProbe),
		ProbeTimeout:      c.GetStringFlagValue(flags.ClusterProbeTimeout),
		APIServer:         c.GetStringFlagValue(flags.ClusterAPIServer),
		OutputDir:         c.GetStringFlagValue(flags.OutputDir),
		ServerId:          c.GetStringFlagValue(flags.ServerId),
		IgnoreUnreachable: c.GetBoolFlagValue(flags.ClusterIgnoreUnreachable),
		Args:              c.Arguments,
	}
}

func ClusterScanCmd(c *components.Context) error {
	params := getClusterScanParams(c)
	// Validate first: a bad command line must fail before any network call, with the problem and the help.
	if err := params.Validate(); err != nil {
		log.Error(err.Error())
		if c.PrintCommandHelp != nil {
			_ = c.PrintCommandHelp(c.CommandName)
		}
		return err
	}
	serverDetails, err := CreateServerDetailsFromFlags(c)
	if err != nil {
		return err
	}
	return newClusterScanCommand(params, serverDetails).Run(context.Background())
}

// newClusterScanCommand wires the production implementations: the Analyzer Manager runner, the summary reader and the Xray uploader.
func newClusterScanCommand(params *cluster.Params, serverDetails *config.ServerDetails) *cluster.ScanCommand {
	return cluster.NewScanCommand(params).
		SetServerDetails(serverDetails).
		SetRunner(jas.NewClusterRunner()).
		SetSummaryReader(cluster.NewSummaryReader()).
		SetUploader(cluster.NewXrayUploader(serverDetails)).
		SetPrerequisites(&clusterPrerequisites{serverDetails: serverDetails})
}

// clusterPrerequisites checks entitlement and versions, then downloads the Analyzer Manager (never falling back to 1.60.0).
type clusterPrerequisites struct {
	serverDetails *config.ServerDetails
}

func (p *clusterPrerequisites) Prepare(_ context.Context) error {
	xrayManager, err := securityxray.CreateXrayServiceManager(p.serverDetails)
	if err != nil {
		return err
	}
	if err = jas.CheckClusterScanPrerequisites(xrayManager); err != nil {
		return err
	}
	_, err = jas.DownloadClusterAnalyzerManager("", p.serverDetails)
	return err
}

func (p *clusterPrerequisites) ClassifyExitCode(exitCode int) (bool, error) {
	return jas.ClassifyClusterExitCode(exitCode)
}
