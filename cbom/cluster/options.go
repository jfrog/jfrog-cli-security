package cluster

import (
	"fmt"
	"regexp"
	"strconv"

	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
)

// AnalyzerManagerCommand is the Analyzer Manager command that runs the cluster scanner.
const AnalyzerManagerCommand = "cluster-cbom"

// Names of the scanner flags. The same names are the flags of "jf cluster scan" that are forwarded to the scanner.
const (
	ContextFlag               = "context"
	AllContextsFlag           = "all-contexts"
	IncludeFlag               = "include"
	ExcludeFlag               = "exclude"
	JobsFlag                  = "jobs"
	ClusterTimeoutFlag        = "cluster-timeout"
	NoProbeFlag               = "no-probe"
	ProbeTimeoutFlag          = "probe-timeout"
	APIServerFlag             = "api-server"
	MaxProbeTargetsFlag       = "max-probe-targets"
	DetectTLSInterceptionFlag = "detect-tls-interception"
	EKSClusterFlag            = "eks-cluster"
	AWSRegionFlag             = "aws-region"
	OutputDirFlag             = "output-dir"
)

// MaxProbeTargetsLimit is the scanner's upper bound of --max-probe-targets. Its default (200) is stated in the flag help only,
// so that an unset flag is not forwarded.
const MaxProbeTargetsLimit = 100000

// Options are the scanner settings. Numbers are kept as the user typed them; an empty value is not forwarded, so the scanner default applies.
type Options struct {
	Context               string
	AllContexts           bool
	Include               []string
	Exclude               []string
	Jobs                  string
	ClusterTimeout        string
	NoProbe               bool
	ProbeTimeout          string
	APIServer             string
	MaxProbeTargets       string
	DetectTLSInterception bool
	EKSCluster            string
	AWSRegion             string
}

// Validate checks the flag combination. It performs no I/O and no network call.
func (o Options) Validate() error {
	if len(o.Include) > 0 && !o.AllContexts {
		return errorutils.CheckErrorf("--%s can be used only together with --%s", IncludeFlag, AllContextsFlag)
	}
	if len(o.Exclude) > 0 && !o.AllContexts {
		return errorutils.CheckErrorf("--%s can be used only together with --%s or --%s", ExcludeFlag, AllContextsFlag, IncludeFlag)
	}
	if o.AllContexts && o.Context != "" {
		return errorutils.CheckErrorf("--%s and --%s cannot be used together", AllContextsFlag, ContextFlag)
	}
	if err := validatePatterns(IncludeFlag, o.Include); err != nil {
		return err
	}
	if err := validatePatterns(ExcludeFlag, o.Exclude); err != nil {
		return err
	}
	if o.Jobs != "" && !o.AllContexts {
		return errorutils.CheckErrorf("--%s can be used only together with --%s", JobsFlag, AllContextsFlag)
	}
	if o.APIServer != "" && o.AllContexts {
		return errorutils.CheckErrorf("--%s and --%s cannot be used together", APIServerFlag, AllContextsFlag)
	}
	for flag, value := range map[string]string{ClusterTimeoutFlag: o.ClusterTimeout, ProbeTimeoutFlag: o.ProbeTimeout} {
		if value == "" {
			continue
		}
		if n, err := strconv.Atoi(value); err != nil || n < 1 {
			return errorutils.CheckErrorf("invalid value for --%s: %q, must be a positive integer", flag, utils.Sanitize(value))
		}
	}
	if o.MaxProbeTargets != "" {
		if n, err := strconv.Atoi(o.MaxProbeTargets); err != nil || n < 0 || n > MaxProbeTargetsLimit {
			return errorutils.CheckErrorf("invalid value for --%s: %q, must be an integer between 0 (no cap) and %d", MaxProbeTargetsFlag, utils.Sanitize(o.MaxProbeTargets), MaxProbeTargetsLimit)
		}
	}
	if (o.EKSCluster != "" || o.AWSRegion != "") && o.AllContexts {
		return errorutils.CheckErrorf("--%s and --%s cannot be used together with --%s", EKSClusterFlag, AWSRegionFlag, AllContextsFlag)
	}
	if o.Jobs != "" {
		if jobs, err := strconv.Atoi(o.Jobs); err != nil || jobs < 1 {
			return errorutils.CheckErrorf("invalid value for --%s: %q, must be a positive number", JobsFlag, o.Jobs)
		}
	}
	return nil
}

// validatePatterns checks that every item of a repeatable regex flag compiles as a Go regular expression.
func validatePatterns(flag string, patterns []string) error {
	for _, pattern := range patterns {
		if _, err := regexp.Compile(pattern); err != nil {
			return errorutils.CheckErrorf("invalid regular expression %q in --%s: %s", utils.Sanitize(pattern), flag, utils.Sanitize(err.Error()))
		}
	}
	return nil
}

// Args builds the Analyzer Manager argument list, starting with the command. Flags that are not set are not forwarded,
// so with no cluster flag the scanner scans only the current context.
func (o Options) Args(outputDir string) []string {
	args := []string{AnalyzerManagerCommand}
	add := func(flag, value string) {
		if value != "" {
			args = append(args, fmt.Sprintf("--%s=%s", flag, value))
		}
	}
	add(ContextFlag, o.Context)
	if o.AllContexts {
		args = append(args, "--"+AllContextsFlag)
	}
	// The scanner's --include and --exclude are repeatable: one flag per item.
	for _, pattern := range o.Include {
		add(IncludeFlag, pattern)
	}
	for _, pattern := range o.Exclude {
		add(ExcludeFlag, pattern)
	}
	add(JobsFlag, o.Jobs)
	add(ClusterTimeoutFlag, o.ClusterTimeout)
	if o.NoProbe {
		args = append(args, "--"+NoProbeFlag)
	}
	add(ProbeTimeoutFlag, o.ProbeTimeout)
	add(APIServerFlag, o.APIServer)
	add(MaxProbeTargetsFlag, o.MaxProbeTargets)
	if o.DetectTLSInterception {
		args = append(args, "--"+DetectTLSInterceptionFlag)
	}
	add(EKSClusterFlag, o.EKSCluster)
	add(AWSRegionFlag, o.AWSRegion)
	add(OutputDirFlag, outputDir)
	return args
}
