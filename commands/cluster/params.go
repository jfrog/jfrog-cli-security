package cluster

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
)

// Params are the parsed and validated flags of "jf cluster scan".
type Params struct {
	Cbom              bool
	Context           string
	AllContexts       bool
	Include           []string
	Exclude           []string
	Jobs              string
	ClusterTimeout    string
	NoProbe           bool
	ProbeTimeout      string
	APIServer         string
	OutputDir         string
	ServerId          string
	IgnoreUnreachable bool
	// Format is the stdout format: FormatTable (default when empty) or FormatJSON. It is not forwarded to the Analyzer Manager.
	Format string
	// Args are positional arguments; none are accepted.
	Args []string
}

// SplitList splits a semicolon-separated flag value and drops empty items.
func SplitList(value string) (items []string) {
	for _, item := range strings.Split(value, ";") {
		if item = strings.TrimSpace(item); item != "" {
			items = append(items, item)
		}
	}
	return
}

// Validate checks the flag combination. It performs no I/O and no network call.
func (p *Params) Validate() error {
	if len(p.Args) > 0 {
		return errorutils.CheckErrorf("unexpected argument %q: 'jf cluster scan' takes flags only", p.Args[0])
	}
	if !p.Cbom {
		return errorutils.CheckErrorf("the --%s flag is required: 'jf cluster scan' currently supports only CBOM scans", CbomFlag)
	}
	if (len(p.Include) > 0 || len(p.Exclude) > 0) && !p.AllContexts {
		return errorutils.CheckErrorf("--%s and --%s can be used only together with --%s", IncludeFlag, ExcludeFlag, AllContextsFlag)
	}
	if p.AllContexts && p.Context != "" {
		return errorutils.CheckErrorf("--%s and --%s cannot be used together", AllContextsFlag, ContextFlag)
	}
	switch p.Format {
	case "", FormatTable, FormatJSON:
	default:
		return errorutils.CheckErrorf("invalid value for --%s: %q, acceptable values are: %s, %s", FormatFlag, utils.Sanitize(p.Format), FormatTable, FormatJSON)
	}
	if p.Jobs != "" {
		if jobs, err := strconv.Atoi(p.Jobs); err != nil || jobs < 1 {
			return errorutils.CheckErrorf("invalid value for --%s: %q, must be a positive number", JobsFlag, p.Jobs)
		}
	}
	return nil
}

// BuildAnalyzerManagerArgs builds the Analyzer Manager argument list. Flags the user did not set are not forwarded,
// so with no cluster flag the scanner scans only the current context.
func BuildAnalyzerManagerArgs(p *Params, outputDir string) []string {
	args := []string{AnalyzerManagerCommand}
	add := func(flag, value string) {
		if value != "" {
			args = append(args, fmt.Sprintf("--%s=%s", flag, value))
		}
	}
	add(ContextFlag, p.Context)
	if p.AllContexts {
		args = append(args, "--"+AllContextsFlag)
	}
	add(IncludeFlag, strings.Join(p.Include, ","))
	add(ExcludeFlag, strings.Join(p.Exclude, ","))
	add(JobsFlag, p.Jobs)
	add(ClusterTimeoutFlag, p.ClusterTimeout)
	if p.NoProbe {
		args = append(args, "--"+NoProbeFlag)
	}
	add(ProbeTimeoutFlag, p.ProbeTimeout)
	add(APIServerFlag, p.APIServer)
	add(OutputDirFlag, outputDir)
	return args
}
