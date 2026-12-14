package cli

import (
	"context"

	"github.com/jfrog/jfrog-cli-core/v2/plugins/components"
	flags "github.com/jfrog/jfrog-cli-security/cli/docs"
	clusterScanDocs "github.com/jfrog/jfrog-cli-security/cli/docs/cluster/scan"
	"github.com/jfrog/jfrog-cli-security/commands/cluster"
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
	return cluster.NewScanCommand(params).Run(context.Background())
}
