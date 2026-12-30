package cluster

import (
	"context"

	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-security/jas"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
	"github.com/jfrog/jfrog-client-go/utils/log"
)

// scanName names the scan in the Analyzer Manager error messages.
const scanName = "cluster scan"

// Exit codes of the scanner (see the scanner README, "Exit codes"). The Analyzer Manager passes 110-114 through unchanged. In each
// of them the scanner ran and its summary.json holds the outcome: 110 is a usage error before any cluster is contacted, 111 no
// matching context, 112 some clusters failed, 113 none was scanned, 114 some were unreachable.
const (
	exitOK         = 0
	exitScannerMin = 110
	exitScannerMax = 114
)

// Runner runs an Analyzer Manager command and returns its raw exit code. The error is non-nil only when the process could not be
// started or waited for; a non-zero exit code is not an error. jas.AnalyzerManagerRunner is the production implementation.
type Runner interface {
	Run(ctx context.Context, req jas.AnalyzerManagerRunRequest) (exitCode int, err error)
}

// Scanner runs the cluster scanner through the Analyzer Manager and reads what it wrote.
type Scanner struct {
	runner        Runner
	serverDetails *config.ServerDetails
}

// NewScanner returns a Scanner that starts the Analyzer Manager with the given runner. serverDetails are the Platform credentials
// the Analyzer Manager needs for its entitlement check; they may be nil in tests.
func NewScanner(runner Runner, serverDetails *config.ServerDetails) *Scanner {
	return &Scanner{runner: runner, serverDetails: serverDetails}
}

// Scan runs the scanner with options into outputDir and returns its summary. It stops when ctx is cancelled: interrupted is then
// true, and the summary holds the clusters that finished (Summary.Complete is false). A scan that ends with an Analyzer Manager error
// or with no readable summary is an error. A summary that is not complete after a normal exit is returned as is: the caller decides.
func (s *Scanner) Scan(ctx context.Context, opts Options, outputDir string) (summary *Summary, interrupted bool, err error) {
	exitCode, runErr := s.runner.Run(ctx, jas.AnalyzerManagerRunRequest{Args: opts.Args(outputDir), ServerDetails: s.serverDetails})
	interrupted = ctx.Err() != nil
	if runErr != nil && !interrupted {
		return nil, false, runErr
	}
	if interrupted {
		log.Warn("The scan was interrupted. Clusters that finished are uploaded.")
	} else if err = checkExitCode(exitCode); err != nil {
		return nil, false, err
	}
	if summary, err = ReadSummary(outputDir); err != nil {
		if interrupted {
			return nil, true, errorutils.CheckErrorf("the scan was interrupted and no usable results were produced: %s", err.Error())
		}
		return nil, false, errorutils.CheckErrorf("the scanner results are unusable, nothing was uploaded: %s", err.Error())
	}
	return summary, interrupted, nil
}

// checkExitCode accepts the exit codes with which the scanner ran. Any other code is an Analyzer Manager failure (not entitled,
// unsupported command or system, no scanner, handshake key, ...) or unexpected; it is never success.
func checkExitCode(exitCode int) error {
	if exitCode == exitOK || (exitCode >= exitScannerMin && exitCode <= exitScannerMax) {
		return nil
	}
	if err := jas.AnalyzerManagerExitCodeError(exitCode, scanName); err != nil {
		return err
	}
	return errorutils.CheckErrorf("the Analyzer Manager exited with unexpected exit code %d", exitCode)
}
