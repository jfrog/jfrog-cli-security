package cluster

import (
	"strings"

	"github.com/jfrog/jfrog-cli-core/v2/common/format"
	scanner "github.com/jfrog/jfrog-cli-security/cbom/cluster"
	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
)

const (
	// CbomFlag selects the kind of scan; only the CBOM scan exists.
	CbomFlag   = "cbom"
	FormatFlag = "format"
)

// Params are the parsed and validated flags of "jf cluster scan".
type Params struct {
	Cbom                  bool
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
	OutputDir             string
	ServerId              string
	// AnalyzerManagerPath is a local Analyzer Manager binary to run instead of the downloaded one (hidden flag).
	AnalyzerManagerPath string
	// Project is the JFrog project key for a project-scoped access token; it is not forwarded to the scanner.
	Project           string
	IgnoreUnreachable bool
	// Format is the stdout format: table (default when empty) or simple-json. It is not forwarded to the Analyzer Manager.
	Format string
	// ExtendedTable adds the classical risk, the asset types and the not-measured detail to the table output.
	ExtendedTable bool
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
	if len(p.Include) > 0 && !p.AllContexts && (p.Context != "" || p.APIServer != "" || p.EKSCluster != "" || p.AWSRegion != "") {
		return errorutils.CheckErrorf("--include selects among all the contexts, so it cannot be used together with --context, --api-server, --eks-cluster or --aws-region")
	}
	if err := p.scannerOptions().Validate(); err != nil {
		return err
	}
	switch p.Format {
	case "", string(format.Table), string(format.SimpleJson):
	default:
		return errorutils.CheckErrorf("invalid value for --%s: %q, acceptable values are: %s, %s", FormatFlag, utils.Sanitize(p.Format), format.Table, format.SimpleJson)
	}
	return nil
}

// allContexts is true with --all-contexts, and also with --include: the include patterns select among all the contexts, so
// providing them implies the flag.
func (p *Params) allContexts() bool { return p.AllContexts || len(p.Include) > 0 }

// scannerOptions are the flags that are forwarded to the scanner.
func (p *Params) scannerOptions() scanner.Options {
	return scanner.Options{
		Context: p.Context, AllContexts: p.allContexts(), Include: p.Include, Exclude: p.Exclude, Jobs: p.Jobs,
		ClusterTimeout: p.ClusterTimeout, NoProbe: p.NoProbe, ProbeTimeout: p.ProbeTimeout, APIServer: p.APIServer,
		MaxProbeTargets: p.MaxProbeTargets, DetectTLSInterception: p.DetectTLSInterception, EKSCluster: p.EKSCluster, AWSRegion: p.AWSRegion,
	}
}
