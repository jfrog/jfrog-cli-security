package cluster

import (
	"context"
	"fmt"
	scanner "github.com/jfrog/jfrog-cli-security/cbom/cluster"
	"io"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strings"
	"syscall"

	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-security/jas"
	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
	ioUtils "github.com/jfrog/jfrog-client-go/utils/io"
	"github.com/jfrog/jfrog-client-go/utils/io/fileutils"
	"github.com/jfrog/jfrog-client-go/utils/log"
)

// Runner runs the Analyzer Manager command of the cluster scanner and returns its raw exit code.
// The error is non-nil only when the process could not be started or waited for; a non-zero exit code is not an error.
// Stdout and stderr of the scanner must go to the CLI logger (stderr), stdin must be closed.
// On ctx cancellation the runner waits (bounded) for the process, then returns its exit code.
type Runner interface {
	Run(ctx context.Context, req jas.AnalyzerManagerRunRequest) (exitCode int, err error)
}

// ScanCommand is "jf cluster scan --cbom".
type ScanCommand struct {
	params   *Params
	runner   Runner
	reader   scanner.SummaryReader
	uploader Uploader
	// prepare checks the prerequisites and downloads the Analyzer Manager; a field so tests can replace the network calls.
	prepare func(ctx context.Context) error
	// serverDetails are handed to the runner. stdout receives the summary (table, or one JSON document with --format json); everything else goes to the logger (stderr).
	serverDetails *config.ServerDetails
	stdout        io.Writer
}

func NewScanCommand(params *Params) *ScanCommand {
	return &ScanCommand{params: params}
}

func (c *ScanCommand) SetRunner(r Runner) *ScanCommand                       { c.runner = r; return c }
func (c *ScanCommand) SetSummaryReader(r scanner.SummaryReader) *ScanCommand { c.reader = r; return c }
func (c *ScanCommand) SetUploader(u Uploader) *ScanCommand                   { c.uploader = u; return c }

// SetPrepare replaces the default prerequisite step (Xray version and entitlement check, Analyzer Manager download).
func (c *ScanCommand) SetPrepare(f func(ctx context.Context) error) *ScanCommand {
	c.prepare = f
	return c
}
func (c *ScanCommand) SetServerDetails(s *config.ServerDetails) *ScanCommand {
	c.serverDetails = s
	return c
}
func (c *ScanCommand) SetStdout(w io.Writer) *ScanCommand { c.stdout = w; return c }

// ResolveOutputDir returns the directory the scanner writes to. When the user gave none, a CLI temp dir is created
// so the CLI always knows where summary.json is. The directory is never deleted: it holds the CBOM files.
// A user-given directory must not exist yet or be empty, and on unix must not be group or world writable: otherwise a
// stale or planted summary.json / *.cdx.json could be read as the result of this run.
func ResolveOutputDir(p *Params) (dir string, err error) {
	if p.OutputDir == "" {
		return fileutils.CreateTempDir()
	}
	info, statErr := os.Stat(p.OutputDir)
	switch {
	case statErr == nil:
		if !info.IsDir() {
			return "", errorutils.CheckErrorf("the output directory %q is not a directory", utils.Sanitize(p.OutputDir))
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
			return "", errorutils.CheckErrorf("the output directory %q is group or world writable (mode %04o); use a private directory (chmod 700)", utils.Sanitize(p.OutputDir), info.Mode().Perm())
		}
		entries, readErr := os.ReadDir(p.OutputDir)
		if readErr != nil {
			return "", errorutils.CheckError(readErr)
		}
		if len(entries) > 0 {
			return "", errorutils.CheckErrorf("the output directory %q is not empty: use an empty or a new directory so results of an earlier run are never uploaded", utils.Sanitize(p.OutputDir))
		}
		return p.OutputDir, nil
	case !os.IsNotExist(statErr):
		return "", errorutils.CheckError(statErr)
	}
	if err = os.MkdirAll(p.OutputDir, 0o700); err != nil {
		return "", errorutils.CheckError(err)
	}
	return p.OutputDir, nil
}

// ServerDetails, CommandName and SetProgress, with Run, make the command a progressbar.CommandWithProgress.
func (c *ScanCommand) ServerDetails() (*config.ServerDetails, error) { return c.serverDetails, nil }

func (c *ScanCommand) CommandName() string { return "cluster_scan" }

// SetProgress does nothing: the bar is only a spinner, the per-cluster progress is in the log.
func (c *ScanCommand) SetProgress(ioUtils.ProgressMgr) {}

func (c *ScanCommand) Run() error { return c.RunWithContext(context.Background()) }

// RunWithContext validates the flags, checks the prerequisites, runs the scanner, uploads every ok cluster and prints a summary
// on stdout: a table (default) or, with --format json, one JSON document. The returned error carries the exit code decision: nil iff every selected cluster was scanned and uploaded.
func (c *ScanCommand) RunWithContext(ctx context.Context) error {
	// Validation happens first, so a bad command line never reaches the network or the Analyzer Manager.
	if err := c.params.Validate(); err != nil {
		return err
	}
	if c.runner == nil || c.uploader == nil {
		return errorutils.CheckErrorf("'jf cluster scan' is not fully configured")
	}
	if c.reader == nil {
		c.reader = scanner.NewSummaryReader()
	}
	if c.stdout == nil {
		c.stdout = os.Stdout
	}
	if c.prepare == nil {
		c.prepare = c.prepareScan
	}
	// Nothing is scanned or uploaded when a prerequisite is missing.
	if err := c.prepare(ctx); err != nil {
		return err
	}
	outputDir, err := ResolveOutputDir(c.params)
	if err != nil {
		return err
	}
	summary, interrupted, err := c.scan(ctx, outputDir)
	if err != nil {
		// The directory may hold the scanner's partial output; tell the user where it is.
		log.Info(fmt.Sprintf("Output directory: %s", utils.Sanitize(outputDir)))
		return err
	}
	report, failures := c.uploadAndReport(ctx, summary, outputDir, interrupted)
	if c.params.Format == FormatJSON {
		if err = writeReport(c.stdout, report); err != nil {
			return errorutils.CheckError(err)
		}
		// stdout holds only the JSON document: the directory is in it, the hostnames note goes to stderr.
		log.Info(fmt.Sprintf("Output directory: %s", utils.Sanitize(outputDir)))
		log.Info("The files in the output directory contain cluster hostnames and addresses; handle them accordingly.")
	} else if err = writeTableReport(c.stdout, report, c.params.ExtendedTable); err != nil {
		return errorutils.CheckError(err)
	}
	if len(failures) > 0 {
		return errorutils.CheckErrorf("cluster scan did not succeed: %s", strings.Join(failures, "; "))
	}
	return nil
}

// notifyContext is signal.NotifyContext; a variable so tests can observe when the signal handler is released.
var notifyContext = signal.NotifyContext

// scan runs the Analyzer Manager and reads its summary. On interrupt the finished clusters of an incomplete summary are kept.
func (c *ScanCommand) scan(ctx context.Context, outputDir string) (summary *scanner.Summary, interrupted bool, err error) {
	scanCtx, stop := notifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	// Restore the default signal behaviour as soon as the first signal is seen, not only after the runner returns:
	// the runner waits for the scanner to wind down, and a second interrupt during that wait must force-quit the CLI.
	go func() {
		<-scanCtx.Done()
		stop()
	}()
	log.Info("Scanning clusters...")
	exitCode, runErr := c.runner.Run(scanCtx, jas.AnalyzerManagerRunRequest{Args: c.params.scannerOptions().Args(outputDir), ServerDetails: c.serverDetails})
	interrupted = scanCtx.Err() != nil
	// A second interrupt during the uploads stops the CLI (stop is idempotent).
	stop()
	if runErr != nil && !interrupted {
		return nil, false, runErr
	}
	if !interrupted {
		scannerRan, classifyErr := jas.ClassifyCbomExitCode(exitCode, "cluster scan")
		if classifyErr != nil {
			return nil, false, classifyErr
		}
		if !scannerRan {
			return nil, false, errorutils.CheckErrorf("the cluster scanner did not run (exit code %d)", exitCode)
		}
	} else {
		log.Warn("The scan was interrupted. Clusters that finished are uploaded.")
	}
	read := c.reader.Read
	if r, ok := c.reader.(scanner.IncompleteSummaryReader); ok && interrupted {
		read = r.ReadIncomplete
	}
	if summary, err = read(outputDir); err != nil {
		if interrupted {
			return nil, true, errorutils.CheckErrorf("the scan was interrupted and no usable results were produced: %s", utils.Sanitize(err.Error()))
		}
		return nil, false, errorutils.CheckErrorf("the scanner results are unusable, nothing was uploaded: %s", utils.Sanitize(err.Error()))
	}
	return summary, interrupted, nil
}

func (c *ScanCommand) uploadAndReport(ctx context.Context, summary *scanner.Summary, outputDir string, interrupted bool) (*Report, []string) {
	summary = sortedSummary(summary)
	report := &Report{SchemaVersion: ReportSchemaVersion, Complete: summary.Complete && !interrupted, OutputDir: utils.SanitizeText(outputDir, utils.MaxPrintedTextRunes), Clusters: []ClusterReport{}}
	var failures []string
	fail := func(name, what string) { failures = append(failures, fmt.Sprintf("%s: %s", name, what)) }
	if interrupted {
		failures = append(failures, "the scan was interrupted")
	} else if !summary.Complete {
		failures = append(failures, "the scanner summary is incomplete")
	}
	if len(summary.Clusters) == 0 {
		failures = append(failures, "no cluster was scanned")
	}
	// Uploads of finished clusters continue after an interrupt.
	uploadCtx := context.WithoutCancel(ctx)
	for _, cl := range summary.Clusters {
		name := scanner.ClusterIdentity(cl)
		entry := ClusterReport{Cluster: name, Context: cl.Context, Scan: scanReport(cl), Upload: UploadInfo{Status: UploadStatusSkipped, ReasonCode: ReasonScanNotOk}}
		switch {
		case scanner.HasCbom(cl.Status) && cl.InvalidOutput == "":
			log.Info(fmt.Sprintf("Uploading the CBOM of cluster %s...", name))
			res := c.uploader.Upload(uploadCtx, cl)
			if res.Uploaded {
				entry.Upload = UploadInfo{Status: UploadStatusUploaded, ReasonCode: noReason, Repository: res.Repo, Path: res.Path, Link: res.Link}
				log.Info(fmt.Sprintf("Cluster %s uploaded: %s", name, utils.SanitizeText(res.Path, utils.MaxPrintedTextRunes)))
			} else {
				entry.Upload = UploadInfo{Status: UploadStatusFailed, ReasonCode: utils.Sanitize(res.ReasonCode)}
				fail(name, "upload failed ("+utils.Sanitize(res.ReasonCode)+")")
			}
		case scanner.HasCbom(cl.Status):
			log.Warn(fmt.Sprintf("Cluster %s: the CBOM file is invalid and is not uploaded: %s", name, utils.Sanitize(cl.InvalidOutput)))
			fail(name, "invalid scanner output")
		case cl.Status == scanner.StatusUnreachable:
			if !c.params.IgnoreUnreachable {
				fail(name, "cluster unreachable")
			}
		default:
			fail(name, "scan failed")
		}
		report.Clusters = append(report.Clusters, entry)
	}
	return report, failures
}

func scanReport(cl scanner.ClusterResult) ScanReport {
	r := ScanReport{Status: cl.Status, ReasonCode: cl.ReasonCode, NotMeasured: []scanner.NotMeasuredEntry{}}
	if scanner.HasCbom(cl.Status) && cl.InvalidOutput != "" {
		r.Status, r.ReasonCode = scanner.StatusFailed, scanner.InvalidOutputReason
	}
	if r.ReasonCode == "" {
		r.ReasonCode = noReason
	}
	if scanner.HasCbom(cl.Status) && cl.InvalidOutput == "" {
		if len(cl.NotMeasured) > 0 {
			r.Partial, r.NotMeasured = true, cl.NotMeasured
		}
		r.PostureCounts = cl.PostureCounts
		r.ClassicalRiskCounts = cl.ClassicalRiskCounts
		r.AssetCounts = cl.AssetCounts
	}
	return r
}

// statusOrder ranks the scan statuses for the output: what needs attention first.
var statusOrder = map[string]int{scanner.StatusFailed: 0, scanner.StatusUnreachable: 1, scanner.StatusOK: 2, scanner.StatusEmpty: 3}

// sortedSummary returns a copy of the summary with the clusters ordered by status (failed, unreachable, ok, empty; an unknown
// status last), then by cluster name, then by context, so the output is stable.
func sortedSummary(summary *scanner.Summary) *scanner.Summary {
	sorted := *summary
	sorted.Clusters = append([]scanner.ClusterResult(nil), summary.Clusters...)
	rank := func(status string) int {
		if r, ok := statusOrder[status]; ok {
			return r
		}
		return len(statusOrder)
	}
	sort.SliceStable(sorted.Clusters, func(i, j int) bool {
		a, b := sorted.Clusters[i], sorted.Clusters[j]
		if ra, rb := rank(a.Status), rank(b.Status); ra != rb {
			return ra < rb
		}
		if a.ClusterName != b.ClusterName {
			return a.ClusterName < b.ClusterName
		}
		return a.Context < b.Context
	})
	return &sorted
}
